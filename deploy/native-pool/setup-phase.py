#!/usr/bin/env python3
"""Install the native pool tix reviewer and enroll the designated monitor."""

import argparse
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent


def setup(review_root, listener_source, monitor_principal):
    proposer = review_root / "repository-proposer"
    try:
        principal = proposer.read_text().strip()
    except (OSError, UnicodeError) as error:
        raise ValueError(f"Cannot read the reviewer configuration at {proposer}") from error
    if not re.fullmatch(r"[0-9a-f]{64}", principal):
        raise ValueError(f"Invalid repository proposer public key in {proposer}")

    with tempfile.TemporaryDirectory(dir=review_root) as directory:
        listener = Path(directory) / "listener.py"
        shutil.copyfile(listener_source, listener)
        listener.chmod(0o600)
        patch_command = ["patch", "-f", "-F", "0", "-p1", "-i", str(HERE / "reviewer-intake.patch")]
        reverse_check = subprocess.run(
            [*patch_command, "-R", "--dry-run"], cwd=directory, capture_output=True,
        )
        if reverse_check.returncode != 0:
            subprocess.run(patch_command, cwd=directory, check=True)

        role = review_root / "tix"
        role.mkdir(mode=0o700, exist_ok=True)
        subprocess.run(
            [sys.executable, str(HERE / "enroll-monitor.py"), str(role), monitor_principal],
            check=True,
        )
        listener.replace(review_root / "listener.py")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("review_root", type=Path)
    parser.add_argument("listener_source", type=Path)
    parser.add_argument("monitor_principal")
    args = parser.parse_args()
    setup(args.review_root, args.listener_source, args.monitor_principal)


if __name__ == "__main__":
    main()
