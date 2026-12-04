"""Locate the explicitly selected Tixology CLI or the one on the launcher's PATH."""

import os
from pathlib import Path
import shutil


def tix_binary():
    binary = os.environ.get("TIXOLOGY_TURN_BINARY") or shutil.which("tix")
    if not binary or not Path(binary).is_absolute():
        raise ValueError("an absolute tix binary path is required")
    return binary
