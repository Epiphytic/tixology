"""Register the scoped reviewer and its signing session."""
import json
import os
from pathlib import Path
import signal
import tempfile
import time

from slot_capacity import host_alive, process_start


def identity(pid):
    started = process_start(pid)
    if not started or started.split()[0] != str(os.getuid()):
        raise RuntimeError("cannot verify reviewer process identity")
    return {"pid": pid, "state": "running", "process_start": started}


def publish(path):
    pid = os.getpid()
    session = os.getppid()
    if session < 2 or session != os.getsid(0) or session != os.getpgrp():
        raise RuntimeError("reviewer must run under the scoped role launcher")
    record = {**identity(pid), "session": identity(session)}
    pending = tempfile.NamedTemporaryFile(dir=path.parent, prefix=".listener-", delete=False)
    temporary = Path(pending.name)
    try:
        with pending:
            pending.write((json.dumps(record) + "\n").encode())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def stop_registered(path):
    try:
        record = json.loads(path.read_text())
    except FileNotFoundError:
        return
    session = record.get("session", record)
    pid = session["pid"]
    if type(pid) is not int or pid < 2:
        raise RuntimeError("invalid reviewer session identifier")
    current = process_start(pid)
    if current == "":
        return
    if host_alive(session, lambda _: current) is not True or current.split()[0] != str(os.getuid()):
        raise RuntimeError("reviewer registration does not identify a current session")
    try:
        if os.getpgid(pid) != pid or os.getsid(pid) != pid:
            raise RuntimeError("reviewer session is not its own process group")
        os.killpg(pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        current = process_start(pid)
        if current is not None and current != session["process_start"]:
            return
        time.sleep(0.1)
    raise RuntimeError("registered reviewer session did not exit")
