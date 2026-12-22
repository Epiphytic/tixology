"""Select only the existing lock used by the scoped Tix signing session."""
import json
import os
from pathlib import Path
import re
import stat


def inventory_lock(env):
    # Match crates/cli/src/lifecycle.rs inventory_path for an active session.
    namespace = env.get("TIXOLOGY_SESSION_INVENTORY", "")
    if (not env.get("TIXOLOGY_SESSION_SOCKET") or not env.get("TIXOLOGY_SESSION_CAPABILITY")
            or not re.fullmatch(r"[0-9a-fA-F]{64}", namespace)):
        raise ValueError("Start the scoped Tix signing session first")
    for name in ("XDG_STATE_HOME", "XDG_CONFIG_HOME", "HOME"):
        base = Path(env.get(name, ""))
        if base.is_absolute():
            if name == "HOME":
                base = base / ".local/state"
            break
    else:
        raise ValueError("No absolute Tix state directory")
    path = base / "tixology/credentials" / (namespace + ".lock")
    if path.resolve(strict=True) != path:
        raise ValueError("Use a canonical inventory path without symlinks")
    directory, lock = path.parent.lstat(), path.lstat()
    if (not stat.S_ISDIR(directory.st_mode) or not stat.S_ISREG(lock.st_mode)
            or lock.st_nlink != 1 or lock.st_size != 0
            or any(info.st_uid != os.getuid() or info.st_mode & 0o077 for info in (directory, lock))):
        raise ValueError("Expected an owner-only credential directory and private inventory lock")
    return path


if __name__ == "__main__":
    try:
        print(json.dumps(str(inventory_lock(os.environ)), ensure_ascii=False))
    except (OSError, RuntimeError, ValueError) as error:
        raise SystemExit(f"Cannot select the scoped inventory lock: {error}") from None
