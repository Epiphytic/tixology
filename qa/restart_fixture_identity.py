"""Provide test-only identities when the sandbox prohibits ps."""
import os


def process_start(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return ""
    return f"{os.getuid()} fixture {pid}"
