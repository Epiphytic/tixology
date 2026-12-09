"""Test the private monitor patches with source files from both layouts."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[1]
INTEGRATION = ROOT / "integrations/native-pool"
HOURLY = ROOT / "deploy/hourly-build-check"


def run(directory, *args):
    subprocess.run(args, cwd=directory, check=True)


def apply(monitor, patch, *args):
    env = {**os.environ, "GIT_CEILING_DIRECTORIES": str(monitor.resolve().parent)}
    subprocess.run(("git", "apply", *args, str(patch)), cwd=monitor, env=env, check=True)


def exercise(pool, source, roster, *, nested):
    monitor = pool / "monitor"
    monitor.mkdir(parents=True)
    if nested:
        run(pool, "git", "init", "-q")
    patch = INTEGRATION / ("monitor-roster.patch" if roster else "monitor.patch")
    files = ["observe.py", "sentry.py", "health_signals.py"]
    if not roster:
        files.append("test_health_signals.py")
    for name in files:
        shutil.copy2(source / name, monitor / name)
    if roster:
        shutil.copy2(source / "slot_capacity.py", monitor)
        shutil.copy2(source.parent / "builder_roster.py", pool)
    backup = pool / "backup"
    shutil.copytree(monitor, backup)
    before = {path.name: path.read_bytes() for path in monitor.iterdir()}

    apply(monitor, patch, "--check")
    apply(monitor, patch)
    changed = ("observe.py", "sentry.py") if roster else files
    for name in changed:
        assert (monitor / name).read_bytes() != before[name], name
    for path in (INTEGRATION / "slot_capacity.py", HOURLY / "native_pool.py",
                 HOURLY / "supervision.py"):
        shutil.copy2(path, monitor)
    run(monitor, sys.executable, "-B", "sentry.py", "--test")
    run(monitor, sys.executable, "-B", "-m", "py_compile", "observe.py")
    run(monitor, sys.executable, "-B", "-c",
        "from native_pool import observe_coordinator_reservation")
    if roster:
        (pool / "builder-roster.json").write_text('{"builder_capacity": 5}')
        for number in (4, 5):
            slot = pool / f"slot-{number}"
            slot.mkdir()
            (slot / "coordinator-reservation.json").write_text("invalid reservation")
        run(monitor, sys.executable, "-B", "-c", """
import sys
sys.path.insert(0, '..')
from pathlib import Path
from types import SimpleNamespace

from builder_roster import builder_numbers
from slot_capacity import observe_slots

pool = Path.cwd().parent
guardian = SimpleNamespace(selected=lambda *_: {}, signed_status=lambda *_: {})
for reservations_only in (True, False):
    rows = observe_slots(pool, guardian, set(), reservations_only=reservations_only,
                         numbers=builder_numbers(pool))
    expected = [4, 5] if reservations_only else range(1, 6)
    assert list(rows) == [f'slot-{number}' for number in expected], rows
    for number in (4, 5):
        assert rows[f'slot-{number}'] == {'state': 'unknown', 'coordinator_reserved': True}, rows
""")
    else:
        run(monitor, sys.executable, "-B", "-m", "unittest", "test_health_signals")

    apply(monitor, patch, "--check", "--reverse")
    for name in ("slot_capacity.py", "native_pool.py", "supervision.py"):
        if name not in before:
            (monitor / name).unlink()
    shutil.copytree(backup, monitor, dirs_exist_ok=True)
    assert before == {path.name: path.read_bytes() for path in monitor.glob("*.py")}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("legacy_monitor", type=Path)
    parser.add_argument("roster_pool", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as directory:
        for nested in (True, False):
            exercise(Path(directory) / f"legacy-{nested}", args.legacy_monitor, False, nested=nested)
            exercise(Path(directory) / f"roster-{nested}", args.roster_pool / "monitor", True, nested=nested)
