"""Record bounded advisory code-input paths from successful post-edit events."""
import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
import time

from code_index_cache import config, private_dir, role, safe_parts, workspace


def edits(event):
    payload, result = event.get("tool_input"), event.get("tool_response")
    if not isinstance(payload, dict):
        return ()
    tool = event.get("tool_name")
    if tool in ("Edit", "Write", "MultiEdit"):
        path = payload.get("file_path")
        if (isinstance(path, str) and isinstance(result, dict) and not result.get("error")
                and result.get("success") is not False and result.get("filePath") == path):
            return (path,)
    if (tool == "apply_patch" and isinstance(result, str) and result.startswith("Exit code: 0\n")
            and "\nSuccess. Updated the following files:\n" in result):
        text = payload.get("command")
        if not isinstance(text, str) or not text.startswith("*** Begin Patch\n"):
            return ()
        if len(text) > 65_536:
            return None
        prefixes = ("*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: ")
        paths = tuple(line[len(prefix):] for line in text.splitlines()
                      for prefix in prefixes if line.startswith(prefix))
        return paths if len(paths) <= 32 else None
    return ()


def relative_path(root, cwd, value):
    path = Path(value)
    if any(part.casefold() in (".git", "..") for part in path.parts):
        return None
    absolute = cwd / path
    parent = absolute.parent
    if parent.resolve() != parent or absolute.is_symlink():
        return None
    try:
        relative = absolute.relative_to(root).as_posix()
        safe_parts(relative)
    except ValueError:
        return None
    return relative if role(relative) or config(relative) else None


def append(directory, rows, deadline):
    fd = private_dir(directory)
    try:
        out = os.open("dirty", os.O_CREAT | os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK,
                      0o600, dir_fd=fd)
        try:
            while True:
                try:
                    fcntl.flock(out, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        return
                    time.sleep(0.005)
            info = os.fstat(out)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                return
            if info.st_size + sum(map(len, rows)) > 65_536:
                os.ftruncate(out, 0)
                rows = [b'{"broad":true}\n']
            for row in rows:
                os.write(out, row)
        finally:
            os.close(out)
    finally:
        os.close(fd)


def record(event):
    if os.environ.get("TIX_CODE_INDEX_DIRTY") != "1" or not os.environ.get("TIXOLOGY_TURN_BINDING"):
        return
    if not isinstance(event, dict) or event.get("hook_event_name") != "PostToolUse":
        return
    paths = edits(event)
    origin = event.get("cwd")
    if paths == () or not isinstance(origin, str) or not Path(origin).is_absolute():
        return
    deadline = time.monotonic() + 0.85
    try:
        cwd = Path(origin).resolve(strict=True)
        pinned = os.environ.get("TIXOLOGY_TURN_WORKSPACE")
        root, directory = workspace(pinned or cwd, timeout=0.5)
        if not cwd.is_relative_to(root):
            return
        if paths is None or any(len(path.encode()) > 512 for path in paths):
            rows = [b'{"broad":true}\n']
        else:
            safe = {relative for path in paths if (relative := relative_path(root, cwd, path))}
            rows = [(json.dumps(name, ensure_ascii=False) + "\n").encode() for name in sorted(safe)]
            if any(len(row) > 512 for row in rows):
                rows = [b'{"broad":true}\n']
        if rows and time.monotonic() < deadline:
            append(directory, rows, deadline)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        pass
