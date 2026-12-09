#!/usr/bin/env python3
"""Enroll the coordinator-designated monitor in the pool reviewer configuration."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import tempfile

SCOPE = "/task/native-build-pool/"


def enroll(role_directory, principal):
    if not re.fullmatch(r"[0-9a-f]{64}", principal):
        raise ValueError("the monitor principal must be a 64-digit lowercase hex public key")
    config = role_directory / "approved-external-proposers.json"
    entry = {"coordinator_authorized": True, "principal": principal, "scope": SCOPE}
    lock_path = role_directory / "approved-external-proposers.lock"
    with lock_path.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            entries = json.loads(config.read_text())
        except FileNotFoundError:
            entries = []
        if not isinstance(entries, list) or not all(isinstance(row, dict) for row in entries):
            raise ValueError("invalid reviewer configuration")
        if entry in entries:
            return
        with tempfile.NamedTemporaryFile(mode="w", dir=role_directory, delete=False) as output:
            staged = Path(output.name)
            try:
                json.dump([*entries, entry], output, indent=2)
                output.write("\n")
                output.close()
                os.replace(staged, config)
            finally:
                staged.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role_directory", type=Path)
    parser.add_argument("principal")
    args = parser.parse_args()
    enroll(args.role_directory, args.principal)


if __name__ == "__main__":
    main()
