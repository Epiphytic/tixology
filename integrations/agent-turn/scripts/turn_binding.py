"""Validate the private file that binds updates to one ticket lease."""

import json
import os
import stat


def identifier(fields, key):
    value = fields.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"missing {key}")
    return value



def read_binding(path, *, activity=False):
    if not path.is_absolute():
        raise ValueError("TIXOLOGY_TURN_BINDING must be an absolute path")
    parent = path.parent.stat()
    source = path.lstat()
    if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        raise ValueError("place the turn binding in a private, user-owned directory")
    if not stat.S_ISREG(source.st_mode) or source.st_uid != os.getuid() or source.st_mode & 0o022:
        raise ValueError("turn binding must be a regular, user-owned file")
    binding = json.loads(path.read_text(encoding="utf-8"))
    result = {field: identifier(binding, field) for field in ("project", "ticket", "claim")}
    if activity:
        result.update({field: identifier(binding, field) for field in ("origin", "signer", "generation")
                       if field in binding})
    return result


def own_regular_file(info):
    return stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077


def replaceable_hint(path):
    """Allow replacement or removal only of a missing hint or this user's private regular file."""
    try:
        return own_regular_file(os.lstat(path))
    except FileNotFoundError:
        return True
    except OSError:
        return False


def remove_status_hint(path):
    if replaceable_hint(path):
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
