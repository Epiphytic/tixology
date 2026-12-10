"""Install or roll back isolated detached recovery while the guardian is stopped."""
import argparse
import fcntl
import os
from pathlib import Path
import stat
import tempfile

SOURCE = Path(__file__).resolve().parents[2] / "integrations" / "native-pool"
MODULE = "detached_reassignment.py"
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
RUNTIME_RETURN = "    return binary,env\n"
RUNTIME_ADMISSION = """    if identity.get('detached_launch_token'):
        env['TIXOLOGY_DETACHED_LAUNCH_TOKEN']=identity['detached_launch_token']
""" + RUNTIME_RETURN


def replace(path, content, mode=0o600):
    with tempfile.TemporaryDirectory(dir=path.parent) as scratch:
        draft = Path(scratch) / path.name
        draft.write_bytes(content)
        draft.chmod(mode)
        os.replace(draft, path)


def change(runtime, rollback):
    guardian = runtime / "guardian.py"
    expiry = runtime / "expired_reassignment.py"
    module = runtime / MODULE
    launcher = runtime / "launch.py"
    files = (guardian, expiry, module, launcher)
    if any(path.is_symlink() for path in files):
        raise ValueError("runtime file is a symbolic link")
    current = guardian.read_text()
    current_expiry = expiry.read_text()
    candidate_activity = (SOURCE / expiry.name).read_text()
    # Only replace the exact activity helper from the original reassignment runtime.
    database_signature = "def activity_database(git_dir, environment):"
    _, _, candidate_tail = candidate_activity.partition(database_signature)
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
    updated_activity = current_expiry.removesuffix(known) + (
        legacy_activity if rollback else installed_activity
    )
    if current.count(GUARDED) == 1:
        updated = current.replace(GUARDED, TICK) if rollback else current
    elif FENCE not in current and current.count(TICK) == 1:
        updated = current if rollback else current.replace(TICK, GUARDED)
    else:
        raise ValueError("unexpected guardian tick")
    if updated.count(RUNTIME_ADMISSION) == 1:
        if rollback:
            updated = updated.replace(RUNTIME_ADMISSION, RUNTIME_RETURN)
    elif "def runtime(" in updated:
        if updated.count(RUNTIME_RETURN) != 1 or "detached_launch_token" in updated:
            raise ValueError("unexpected guardian runtime")
        if not rollback:
            updated = updated.replace(RUNTIME_RETURN, RUNTIME_ADMISSION)
    if rollback and any(runtime.glob(f"slot-*/{RESERVATION}")):
        raise ValueError("reconcile existing launch reservations before rollback")
    launcher_update = None
    if launcher.exists():
        launch = launcher.read_text()
        pairs = ((ROSTER_IMPORT, RESERVED_IMPORT), (ADMIT, RESERVED_ADMIT), (LOCK, RESERVED_LOCK))
        if all(launch.count(after) == 1 for _, after in pairs):
            if rollback:
                for before, after in pairs:
                    launch = launch.replace(after, before)
        elif all(launch.count(before) == 1 for before, _ in pairs):
            if not rollback:
                for before, after in pairs:
                    launch = launch.replace(before, after)
        elif "builder_roster" in launch or "detached_reassignment" in launch:
            raise ValueError("unexpected roster-aware launcher")
        launcher_update = (launcher, launch)
    source = (SOURCE / MODULE).read_bytes()
    if rollback and module.exists() and module.read_bytes() != source:
        raise ValueError("installed module differs from this revision")
    updates = [(expiry, updated_activity), (guardian, updated)]
    if launcher_update is not None:
        updates.append(launcher_update)
    if not rollback and (not module.exists() or module.read_bytes() != source):
        replace(module, source)
    for path, data in updates:
        if path.read_text() != data:
            replace(path, data.encode(), stat.S_IMODE(path.stat().st_mode))
    if rollback:
        module.unlink(missing_ok=True)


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
