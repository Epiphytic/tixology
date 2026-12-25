#!/usr/bin/env python3
"""Install or restore the native pool observer source files."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import py_compile
import shutil
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory, mkdtemp


PACKAGE = Path(__file__).resolve().parent
HELPER = "observer_sweep.py"
SCRIPTS = ("observe.py", "sentry.py")
DEPENDENCIES = ("health_signals.py", "slot_capacity.py")
BACKUP_PREFIX = "observer-sweep-backup."
RECEIPT = "sources.json"


def copy_source(source, target):
    if source.is_symlink() or not source.is_file():
        raise ValueError(f"expected a regular file at {source}")
    shutil.copy2(source, target)


def save_sources(monitor, directory):
    for name in SCRIPTS:
        copy_source(monitor / name, directory / name)
    helper = monitor / HELPER
    if helper.is_symlink() or helper.exists():
        copy_source(helper, directory / HELPER)


def source_receipt(directory):
    receipt = {}
    for name in (*SCRIPTS, HELPER):
        path = directory / name
        if name == HELPER and not path.is_symlink() and not path.exists():
            receipt[name] = None
            continue
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"expected a regular file at {path}")
        receipt[name] = {
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "mode": stat.S_IMODE(path.stat().st_mode),
        }
    return receipt


def require_sources(actual, expected, message):
    if not isinstance(expected, dict) or actual.keys() != expected.keys():
        raise ValueError("invalid source receipt")
    changed = [name for name in actual if actual[name] != expected[name]]
    if changed:
        raise ValueError(f"{message}: {', '.join(changed)}")


def patch_command(directory, patch, reverse=False):
    command = ["git", "-C", str(directory), "apply", "--include=observe.py", "--include=sentry.py"]
    if reverse:
        command.append("--reverse")
    env = os.environ.copy()
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_PREFIX"):
        env.pop(name, None)
    env["GIT_CEILING_DIRECTORIES"] = str(directory.parent)
    return [*command, str(patch)], env


def layout_patch(directory):
    matches = []
    for name in ("observer-sweep.patch", "observer-sweep-roster.patch"):
        candidate = PACKAGE / name
        command, env = patch_command(directory, candidate)
        check = subprocess.run([*command[:-1], "--check", command[-1]], env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if check.returncode == 0:
            matches.append(candidate)
    if len(matches) != 1:
        raise ValueError("expected the two monitor sources to match one supported layout")
    return matches[0]


def apply_patch(directory, patch, reverse=False):
    command, env = patch_command(directory, patch, reverse)
    original = {name: (directory / name).read_bytes() for name in SCRIPTS}
    subprocess.run(command, check=True, env=env)
    for name in SCRIPTS:
        if (directory / name).read_bytes() == original[name]:
            raise ValueError(f"patch did not change {name}: {patch}")


def check_sources(directory, monitor):
    for name in DEPENDENCIES:
        copy_source(monitor / name, directory / name)
    roster = monitor.parent / "builder_roster.py"
    if roster.exists():
        copy_source(roster, directory.parent / roster.name)
    for source in directory.glob("*.py"):
        py_compile.compile(str(source), doraise=True)
    subprocess.run([sys.executable, "-B", str(directory / "sentry.py"), "--test"], check=True)


def replace_sources(source, monitor, temporary):
    # Make imports available before replacing either script. On rollback to a
    # version without the helper, remove it only after replacing both scripts.
    for name in (HELPER, *SCRIPTS):
        if (source / name).exists():
            copy_source(source / name, temporary / name)
            (temporary / name).replace(monitor / name)
    if not (source / HELPER).exists():
        (monitor / HELPER).unlink(missing_ok=True)


def update(monitor, previous_patch=None, restore=None):
    with TemporaryDirectory(dir=monitor, prefix=".observer-sweep-stage.") as work:
        stage = Path(work) / "stage"
        stage.mkdir()
        publish = Path(work) / "publish"
        publish.mkdir()
        baseline = source_receipt(monitor)
        if restore is None:
            save_sources(monitor, stage)
            if previous_patch is not None:
                if not (stage / HELPER).is_file():
                    raise ValueError(f"the prior installation has no {HELPER}")
                apply_patch(stage, previous_patch, reverse=True)
            elif (stage / HELPER).exists():
                raise ValueError("supply --previous-patch for an existing sweep installation")
            shutil.copyfile(PACKAGE / HELPER, stage / HELPER)
            (stage / HELPER).chmod(0o600)
            apply_patch(stage, layout_patch(stage))
            for name in SCRIPTS:
                (stage / name).chmod(stat.S_IMODE((monitor / name).stat().st_mode))
        else:
            receipt_file = restore / RECEIPT
            if receipt_file.is_symlink() or not receipt_file.is_file():
                raise ValueError(f"no source receipt in {restore}; contact operations for a verified restore")
            receipt = json.loads(receipt_file.read_text())
            if not isinstance(receipt, dict) or receipt.keys() != {"installed", "original"}:
                raise ValueError("invalid source receipt")
            require_sources(baseline, receipt["installed"],
                            "rollback refused; reverse later source changes first")
            save_sources(restore, stage)
            require_sources(source_receipt(stage), receipt["original"],
                            "rollback refused; backup sources changed")
        check_sources(stage, monitor)
        backup = Path(mkdtemp(dir=monitor, prefix=BACKUP_PREFIX))
        save_sources(monitor, backup)
        require_sources(source_receipt(backup), baseline, "monitor sources changed during staging")
        (backup / RECEIPT).write_text(json.dumps({
            "original": baseline,
            "installed": source_receipt(stage),
        }) + "\n")
        require_sources(source_receipt(monitor), baseline, "monitor sources changed during staging")
        try:
            replace_sources(stage, monitor, publish)
        except OSError:
            print(f"Restoring source files from {backup}", file=sys.stderr)
            replace_sources(backup, monitor, publish)
            raise
        return backup


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    install = commands.add_parser("install")
    install.add_argument("--previous-patch", type=Path)
    install.add_argument("monitor", type=Path)
    rollback = commands.add_parser("rollback")
    rollback.add_argument("--backup", required=True, type=Path)
    rollback.add_argument("monitor", type=Path)
    args = parser.parse_args()
    monitor = args.monitor.resolve()
    try:
        if args.command == "install":
            previous = args.previous_patch.resolve() if args.previous_patch is not None else None
            result = update(monitor, previous_patch=previous)
        else:
            backup = args.backup.resolve()
            if backup.parent != monitor or not backup.name.startswith(BACKUP_PREFIX):
                raise ValueError("select a backup from this monitor directory")
            result = update(monitor, restore=backup)
    except (OSError, ValueError, subprocess.CalledProcessError, py_compile.PyCompileError) as error:
        parser.exit(1, f"{error}\n")
    print(result)


if __name__ == "__main__":
    main()
