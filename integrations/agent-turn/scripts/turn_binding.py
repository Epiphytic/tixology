"""Validate the private file that binds updates to one ticket lease."""

import json
import os
import stat


def identifier(fields, key):
    value = fields.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"missing {key}")
    return value



def read_binding(path):
    if not path.is_absolute():
        raise ValueError("TIXOLOGY_TURN_BINDING must be an absolute path")
    parent = path.parent.stat()
    source = path.lstat()
    if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        raise ValueError("place the turn binding in a private, user-owned directory")
    if not stat.S_ISREG(source.st_mode) or source.st_uid != os.getuid() or source.st_mode & 0o022:
        raise ValueError("turn binding must be a regular, user-owned file")
    binding = json.loads(path.read_text(encoding="utf-8"))
    return {field: identifier(binding, field) for field in ("project", "ticket", "claim")}
