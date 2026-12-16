"""Use the latest verified local hook implementation with the same registration."""

import fcntl
import os
from pathlib import Path
import subprocess
import sys


def dispatch(filename):
    if os.environ.get("TIXOLOGY_CODEX_PIN") == "1" or os.environ.get("TIXOLOGY_NATIVE_HELD_LAUNCH_FD"):
        return
    # Non-Codex entry points must not probe the workspace or the user's home.
    path = Path(filename)
    # Codex can pass a release alias symlink under plugins/cache.
    if "native-cache" not in path.parts and "/plugins/cache/tixology" not in path.as_posix():
        return
    script = path.resolve()
    home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex").resolve()
    state = home / "tixology-releases"
    canonical = home / "plugins/cache/tixology/agent-turn"
    if not state.is_dir() or not (script.parents[2] == canonical or
                                  script.is_relative_to(state / "native-cache")):
        return
    # A managed startup must attest the actual native source and reservation.
    if script.name == "intake-hook.py" and os.environ.get("TIXOLOGY_CODEX_RELEASE_REFERENCE"):
        return
    from codex_release_launch import HOST_VERSION, marketplace_guard, running_version
    import codex_release_registry as releases

    try:
        if marketplace_guard(home)[1]:
            return
        version = os.environ.get(HOST_VERSION) or running_version(["codex"], os.environ)
        with releases.locked(home) as state:
            if state is None:
                return
            value = releases.registry(state)
            staged = releases.pending(state, value["rejected"])
            sha = staged["commit"] if staged else None
            if not sha or sha in value["rejected"]:
                sha = value["active"]
            if not sha or sha in value["rejected"] or script.is_relative_to(state / "native-cache" / sha):
                return
            row = releases.anchor(state, sha)
            if staged and staged["commit"] == sha and any(row[k] != v for k, v in staged.items()):
                raise ValueError("pending release differs from anchor")
            root, files = releases.verify(state, row, version)
            target = root / "integrations/agent-turn"
            if (script.parents[1] / "hooks/hooks.json").read_bytes() != (target / "hooks/hooks.json").read_bytes():
                raise ValueError("hook registrations changed, review the new release in Codex")
            relative = "scripts/" + script.name
            if relative not in files:
                raise ValueError("hook implementation is missing")
            lease = (root / "manifest.json").open("rb")
            fcntl.flock(lease, fcntl.LOCK_SH)
            os.set_inheritable(lease.fileno(), True)
        # Start a clean interpreter. Never mix imports or add pyc files to the verified tree.
        with lease:
            os.execv(sys.executable, [sys.executable, "-B", str(target / relative), *sys.argv[1:]])
    except (OSError, ValueError, AttributeError, TypeError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"tix: keeping installed hook: {error}", file=sys.stderr)
