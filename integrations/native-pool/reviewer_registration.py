"""Register the scoped reviewer and its signing session."""
import errno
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


def verified_member(member, group):
    pid = member["pid"]
    if type(pid) is not int or pid < 2:
        raise RuntimeError("invalid reviewer process identifier")
    actual = process_start(pid)
    if actual == "":
        return False
    if (host_alive(member, lambda _: actual) is not True
            or actual.split()[0] != str(os.getuid())):
        raise RuntimeError("reviewer registration does not identify a current process")
    try:
        if os.getpgid(pid) != group or os.getsid(pid) != group:
            raise RuntimeError("reviewer process is outside its registered session")
    except ProcessLookupError:
        return False
    return True


def group_exists(group):
    """Return whether the group could still exist."""
    try:
        os.killpg(group, 0)
    except ProcessLookupError:
        return False
    except PermissionError as error:
        if error.errno != errno.EPERM:
            raise
        # Darwin can return EPERM while exited group members await reaping.
    return True


def stop_registered(path, timeout=10):
    try:
        record = json.loads(path.read_text())
    except FileNotFoundError:
        return
    session = record.get("session", record)
    group = session["pid"]
    if type(group) is not int or group < 2 or group == os.getpgrp():
        raise RuntimeError("invalid reviewer process group")
    members = [record, session] if "session" in record else [record]
    if len(members) == 2 and record["pid"] == group:
        raise RuntimeError("reviewer and session must have distinct process identifiers")
    live = [member for member in members if verified_member(member, group)]
    if not any(verified_member(member, group) for member in live):
        if group_exists(group):
            raise RuntimeError("reviewer process group has no verified registered member")
        return
    try:
        os.killpg(group, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + timeout
    while group_exists(group):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("registered reviewer process group did not exit")
        time.sleep(min(0.1, remaining))


def await_registration(path, process, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("replacement reviewer session exited before preflight")
        try:
            record = json.loads(path.read_text())
        except FileNotFoundError:
            record = {}
        session = record.get("session", {})
        if (session.get("pid") == process.pid
                and verified_member(session, process.pid)
                and verified_member(record, process.pid)):
            return
        time.sleep(0.1)
    raise RuntimeError("replacement reviewer did not register after preflight")
