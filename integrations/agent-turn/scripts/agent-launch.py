#!/usr/bin/env python3
"""Attach a Tixology profile to the host process for its credential lifecycle."""

import os
from pathlib import Path
import signal
import subprocess
import sys

from tix_command import tix_binary


def attached_host(binary, command):
    # exec preserves this PID. Register it before the host can run any hooks.
    registered = subprocess.run(
        [binary, "credentials", "attach", "--pid", str(os.getpid())],
        check=False, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
    )
    if registered.returncode:
        return registered.returncode
    os.execvp(command[0], command)


def launch(binary, command):
    child = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "--attached-host", *command])

    def forward(signum, _frame):
        if child.poll() is None:
            child.send_signal(signum)

    for signum in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
        signal.signal(signum, forward)
    try:
        status = child.wait()
    finally:
        try:
            gc = subprocess.run(
                [binary, "credentials", "gc"], check=False, timeout=15, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
            )
            if gc.returncode:
                print("Credential cleanup is pending. Run tix credentials gc.", file=sys.stderr)
        except (OSError, subprocess.TimeoutExpired):
            print("Credential cleanup is pending. Run tix credentials gc.", file=sys.stderr)
    return status if status >= 0 else 128 - status


if __name__ == "__main__":
    try:
        if len(sys.argv) < 3 or sys.argv[1] not in {"--", "--attached-host"}:
            raise ValueError("usage: agent-launch.py -- <host> [arguments]")
        if not os.environ.get("TIXOLOGY_PROFILE"):
            raise ValueError("set TIXOLOGY_PROFILE before starting the host")
        runner = attached_host if sys.argv[1] == "--attached-host" else launch
        sys.exit(runner(tix_binary(), sys.argv[2:]))
    except (OSError, ValueError) as error:
        print(f"tix agent launcher: {error}", file=sys.stderr)
        sys.exit(1)
