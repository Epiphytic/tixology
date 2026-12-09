"""Read the operator-approved native builder roster."""
import fcntl
import json


ROSTER = "builder-roster.json"
LEGACY_COUNT = 3
EXPANDED_COUNT = 5
NEW_IDENTITY = "identity-five.json"


def builder_numbers(pool):
    try:
        with (pool / ROSTER).open() as source:
            count = json.load(source)["builder_capacity"]
    except FileNotFoundError:
        count = LEGACY_COUNT
    if type(count) is not int or count not in (LEGACY_COUNT, EXPANDED_COUNT):
        raise ValueError("invalid native builder capacity")
    return range(1, count + 1)


def builder_slots(pool):
    return (pool / f"slot-{number}" for number in builder_numbers(pool))


def admitted_slot(pool, slot):
    if slot.parent == pool and slot.resolve() == slot:
        for number in builder_numbers(pool):
            if slot.name == f"slot-{number}":
                return number
    raise ValueError("invalid native builder slot")


def lock_launch(slot):
    # Inherit the lock across exec into agent-launch. A second launch exits
    # before opening a claim wait, even if the guardian died before saving PID.
    lock = (slot / "launch.lock").open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BaseException:
        lock.close()
        raise
    return lock


def bootstrap(slot, pid, live, group_clear):
    """Allow initial dispatch only while there is no local claim evidence."""
    return (
        not (slot / "active.json").exists()
        and not any((slot / "loop").glob("claim-*/binding.json"))
        and (pid is None or (not live(pid) and group_clear(pid)))
    )
