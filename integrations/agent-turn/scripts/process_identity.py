"""Probe the host process start identity for local receipts."""

import os
from pathlib import Path
import subprocess


def process_start(pid):
    """Return the process UID and start time, empty if missing, or None if unknown."""
    if type(pid) is not int or pid <= 0:
        return None
    ps = "/bin/ps" if Path("/bin/ps").exists() else "/usr/bin/ps"
    env = {**os.environ, "LC_ALL": "C", "TZ": "UTC"}
    try:
        result = subprocess.run(
            [ps, "-o", "stat=", "-o", "uid=", "-o", "lstart=", "-p", str(pid)],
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
    return " ".join(fields[1:])
