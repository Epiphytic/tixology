"""Install or roll back isolated detached recovery while the guardian is stopped."""
import argparse
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import tempfile

SOURCE = Path(__file__).resolve().parents[2] / "integrations" / "native-pool"
MODULE = "detached_reassignment.py"
FILES = (MODULE, "expired_reassignment.py", "guardian.py", "launch.py")
SNAPSHOT = ".detached-reassignment-rollback"
RESERVATION = "detached-reassignment-reservation.json"
FENCE = f'DETACHED_REASSIGNMENT_FENCE = "{RESERVATION}"\n\n\n'
TICK = "def tick(n,now):\n    slot=root/f'slot-{n}'\n"
GUARDED = FENCE + TICK + """    try:
        (slot / DETACHED_REASSIGNMENT_FENCE).lstat()
    except FileNotFoundError:
        pass
    else:
        return
"""
ROSTER_IMPORT = "from builder_roster import LEGACY_COUNT, admitted_slot, lock_launch"
ADMIT = "number=admitted_slot(root,slot)"
LOCK = "    lock=lock_launch(slot)\n"
RESERVED_IMPORT = """from builder_roster import LEGACY_COUNT, builder_numbers, lock_launch
from detached_reassignment import launch_slot"""
RESERVED_ADMIT = """ordinary=builder_numbers(root)
number=launch_slot(root,slot,ordinary)"""
RESERVED_LOCK = LOCK + """    if number not in ordinary and os.path.lexists(slot/'supervisor.pid'):
        raise ValueError('detached launch already published a supervisor')
"""
ACTIVITY = "def activity_settled(git_dir, environment):"
# Prefix of the expiry module before acknowledged archive support was added.
LEGACY_EXPIRY_PREFIX_SHA256 = "df18ba18db485f76d5be7412a9b178fd37dd7eb5b1123fe342e88588fe39942f"
RUNTIME_RETURN = "    return binary,env\n"
RUNTIME_ADMISSION = """    if identity.get('detached_launch_token'):
        env['TIXOLOGY_DETACHED_LAUNCH_TOKEN']=identity['detached_launch_token']
""" + RUNTIME_RETURN


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def replace(path, content, mode):
    with tempfile.TemporaryDirectory(dir=path.parent) as scratch:
        draft = Path(scratch) / path.name
        with draft.open("wb") as output:
            output.write(content)
            output.flush()
            os.fchmod(output.fileno(), mode)
            os.fsync(output.fileno())
        os.replace(draft, path)
        sync_directory(path.parent)


def source_file(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"expected a regular file: {path.name}")
    return path.read_bytes(), stat.S_IMODE(info.st_mode)


def candidate(before):
    module, expiry, guardian, launcher = before
    if expiry is None or guardian is None:
        raise ValueError("missing guardian or activity helper")
    current = guardian[0].decode()
    current_expiry = expiry[0].decode()
    expiry_source = (SOURCE / FILES[1]).read_bytes()
    candidate_activity = expiry_source.decode()
    # Accept the original activity helper and its detached runtime replacement.
    database_signature = "def activity_database(git_dir, environment):"
    candidate_prefix, _, candidate_tail = candidate_activity.partition(database_signature)
    database_body, _, settled_body = candidate_tail.partition("\n\ndef activity_settled")
    read_queue = "    with closing(sqlite3.connect(database.as_uri()"
    _, _, queue_body = settled_body.partition(read_queue)
    legacy_body = database_body.removesuffix("    return database\n").replace(
        '"""Resolve the activity queue for the enrolled Git directory."""',
        '"""Read the existing activity enrollment and its queue without writing."""',
    ).replace("return None", "return True", 1)
    legacy_activity = ACTIVITY + legacy_body + read_queue + queue_body
    installed_activity = database_signature + candidate_tail
    for known in (legacy_activity, installed_activity):
        if current_expiry.endswith(known):
            break
    else:
        raise ValueError("unexpected activity helper")
    current_prefix = current_expiry.removesuffix(known)
    if (current_prefix != candidate_prefix
            and sha256(current_prefix.encode()).hexdigest() != LEGACY_EXPIRY_PREFIX_SHA256):
        raise ValueError("unexpected expiry source")
    if current.count(GUARDED) == 1:
        updated = current
    elif FENCE not in current and current.count(TICK) == 1:
        updated = current.replace(TICK, GUARDED)
    else:
        raise ValueError("unexpected guardian tick")
    if "def runtime(" in updated and updated.count(RUNTIME_ADMISSION) != 1:
        if updated.count(RUNTIME_RETURN) != 1 or "detached_launch_token" in updated:
            raise ValueError("unexpected guardian runtime")
        updated = updated.replace(RUNTIME_RETURN, RUNTIME_ADMISSION)
    if launcher is not None:
        launch = launcher[0].decode()
        pairs = ((ROSTER_IMPORT, RESERVED_IMPORT), (ADMIT, RESERVED_ADMIT), (LOCK, RESERVED_LOCK))
        if not all(launch.count(after) == 1 for _, after in pairs):
            if all(launch.count(old) == 1 for old, _ in pairs):
                for old, after in pairs:
                    launch = launch.replace(old, after)
            elif "builder_roster" in launch or "detached_reassignment" in launch:
                raise ValueError("unexpected roster-aware launcher")
        launcher = (launch.encode(), launcher[1])
    source = (SOURCE / MODULE).read_bytes()
    if module is None or module[0] != source:
        module = (source, 0o600)
    return module, (expiry_source, expiry[1]), (updated.encode(), guardian[1]), launcher


def save_snapshot(path, phase, before, after):
    def encode(files):
        return [None if item is None else (item[0].hex(), item[1]) for item in files]

    payload = json.dumps([phase, encode(before), encode(after)]).encode()
    replace(path, sha256(payload).hexdigest().encode() + b"\n" + payload, 0o600)


def read_snapshot(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if info.st_mode != (stat.S_IFREG | 0o600) or info.st_uid != os.getuid():
        raise ValueError("rollback snapshot must be private and owned by the installer")
    digest, _, payload = path.read_bytes().partition(b"\n")
    if digest != sha256(payload).hexdigest().encode():
        raise ValueError("rollback snapshot checksum mismatch")
    phase, before, after = json.loads(payload)
    if phase not in ("installing", "installed", "rolling-back"):
        raise ValueError("unexpected rollback snapshot phase")

    def decode(files):
        if len(files) != len(FILES):
            raise ValueError("unexpected rollback snapshot file count")
        return tuple(None if item is None else (bytes.fromhex(item[0]), item[1]) for item in files)

    return phase, decode(before), decode(after)


def change(runtime, rollback):
    if rollback and any(runtime.glob(f"slot-*/{RESERVATION}")):
        raise ValueError("reconcile existing launch reservations before rollback")
    paths = tuple(runtime / name for name in FILES)
    current = tuple(source_file(path) for path in paths)
    snapshot_path = runtime / SNAPSHOT
    snapshot = read_snapshot(snapshot_path)
    if snapshot is None:
        if rollback:
            raise ValueError("no rollback snapshot for this installation")
        before, after = current, candidate(current)
        if before == after:
            return
        phase = "installing"
        save_snapshot(snapshot_path, phase, before, after)
    else:
        phase, before, after = snapshot
        # An interrupted install writes a prefix. Rollback restores in reverse
        # order so an interrupted rollback leaves the same set of valid states.
        allowed = (after,) if phase == "installed" else (
            after[:index] + before[index:] for index in range(len(paths) + 1)
        )
        if current not in allowed:
            raise ValueError("runtime source drift since the rollback snapshot")

    if rollback:
        if phase != "rolling-back":
            save_snapshot(snapshot_path, "rolling-back", before, after)
        target = before
        updates = reversed(list(zip(paths, current, target)))
    else:
        if phase == "rolling-back":
            raise ValueError("finish the interrupted rollback before installing")
        if snapshot is not None and candidate(before) != after:
            raise ValueError("rollback snapshot belongs to a different installer revision")
        if phase == "installed":
            return
        target = after
        updates = zip(paths, current, target)
    for path, old, new in updates:
        if old == new:
            continue
        if new is None:
            path.unlink()
            sync_directory(runtime)
        else:
            replace(path, *new)
    if tuple(source_file(path) for path in paths) != target:
        raise ValueError("runtime source verification failed")
    if rollback:
        snapshot_path.unlink()
        sync_directory(runtime)
    else:
        save_snapshot(snapshot_path, "installed", before, after)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("--rollback", action="store_true")
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    with (runtime / "guardian.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        change(runtime, args.rollback)


if __name__ == "__main__":
    main()
