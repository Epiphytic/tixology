"""Kick the existing launchd entry when verification or a retry is due."""

import os
from pathlib import Path
import subprocess
import time

from supervision import kick_due, read_json

def check(state, clock, launchctl):
    try:
        result = read_json(state / "latest-check.json", {})
    except (ValueError, OSError):
        result = {}
    if kick_due(result, clock()):
        subprocess.run([launchctl, "kickstart",
                        f"gui/{os.getuid()}/org.epiphytic.tixology.hourly-build-check"], check=True)


if __name__ == "__main__":
    check(Path(__file__).resolve().parent, time.time, "/bin/launchctl")
