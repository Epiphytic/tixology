"""Fail-closed legacy dispatch gate for a stopped-pool scheduler migration."""
import fcntl
import json
from hashlib import sha256
import os
import re
import stat


GENESIS = {"epoch": 0, "owner": "guardian", "digest": "0" * 64}


def unique(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate key")
    return value


def private_json(path, limit=1024):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError("expected a private anchor")
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("oversized anchor")
        return json.loads(data.decode(), object_pairs_hook=unique)


def exists(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def valid(anchor):
    return (type(anchor) is dict and set(anchor) == set(GENESIS)
            and type(anchor["epoch"]) is int and 0 <= anchor["epoch"] < 2**64
            and anchor["owner"] == "guardian" and type(anchor["digest"]) is str
            and re.fullmatch("[0-9a-f]{64}", anchor["digest"]) is not None)


def guardian_owns(slot):
    """Check a trusted external CAS projection. Recheck under launch.lock."""
    try:
        folder = slot.parent / "scheduler-anchors"
        info = folder.lstat()
        if (not re.fullmatch(r"slot-[1-9][0-9]*", slot.name) or slot.resolve(strict=True) != slot
                or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o700 or exists(slot / "managed-owner.json")):
            return False
        anchor = private_json(folder / (slot.name + ".json"))
        if not valid(anchor):
            return False
        rollback = slot / "guardian-owner.json"
        state = slot / "scheduler-owner.json"
        if anchor["epoch"] == 0:
            return anchor == GENESIS and not exists(state) and not exists(rollback)
        receipt = private_json(rollback)
        record = private_json(state, 32 * 1024)
        if (type(record) is not dict or set(record) != {"current", "staged"}
                or record["staged"] is not None or type(record["current"]) is not dict):
            return False
        encoded = json.dumps(record["current"], ensure_ascii=False, separators=(",", ":")).encode()
        digest = sha256(b"tixology/agent-pool/scheduler-anchor/v1\0" + encoded).hexdigest()
        return (valid(receipt) and receipt == anchor and anchor["digest"] != GENESIS["digest"]
                and digest == anchor["digest"])
    except (OSError, TypeError, ValueError, RuntimeError):
        return False


def lock_guardian_launch(slot):
    if slot.resolve(strict=True) != slot or slot.stat().st_uid != os.getuid():
        raise PermissionError("invalid slot directory")
    fd = os.open(slot / "launch.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or info.st_mode & 0o022):
            raise PermissionError("invalid launch lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not guardian_owns(slot):
            raise PermissionError("guardian lacks a current scheduler receipt")
        return os.fdopen(fd, "r+b")
    except BaseException:
        os.close(fd)
        raise


def shadow(rows, canary):
    """Select only the explicitly approved builder. Never contact a broker."""
    candidates = [row for row in rows if row["slot"] == canary]
    if (type(canary) is not int or not 1 <= canary <= 5 or len(candidates) != 1
            or candidates[0]["blockers"] != []):
        raise ValueError("canary is held or missing")
    return canary
