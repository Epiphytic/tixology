"""Locate the explicitly selected Tixology CLI or the one on the launcher's PATH."""

import json
import os
from pathlib import Path
import shutil


def tix_binary():
    binary = os.environ.get("TIXOLOGY_TURN_BINARY") or shutil.which("tix")
    if not binary or not Path(binary).is_absolute():
        raise ValueError("an absolute tix binary path is required")
    return binary


def identity_selection():
    profile = os.environ.get("TIXOLOGY_PROFILE")
    if profile is not None:
        if not profile.strip():
            raise ValueError("TIXOLOGY_PROFILE must name a profile")
        return ["profile", profile]
    pointer = os.environ.get("TIXOLOGY_IDENTITY_FILE")
    if not pointer:
        raise ValueError("set TIXOLOGY_PROFILE or TIXOLOGY_IDENTITY_FILE")
    path = Path(pointer)
    if not path.is_absolute() or not path.is_file():
        raise ValueError("TIXOLOGY_IDENTITY_FILE must name an absolute file")
    identity = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(identity, dict) or not all(
        isinstance(identity.get(key), str) and identity[key].strip() for key in ("profile", "public_key")
    ):
        raise ValueError("identity pointer requires a profile and public_key")
    # Keep the pointer in the child environment. The CLI verifies the actual key.
    return ["pointer", str(path), identity["profile"], identity["public_key"]]
