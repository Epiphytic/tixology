#!/usr/bin/env python3
"""Install timeout cleanup in the native pool proposal listener."""

import argparse
import ast
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import stat
import tempfile

PREDECESSOR = "e9f49721cd71093064f0402d83420bd276a9cd2927f18b963ea49c413fbbb217"
OLD = b"""    ran = subprocess.run(["/Users/newuser/.local/bin/claude","-p","--permission-mode","auto",
                          "--no-session-persistence","--tools","Read,Grep,Glob,Bash",
                          "--allowedTools","Read","Grep","Glob","Bash(git show *)","Bash(git diff *)","Bash(git log *)"],input=prompt,
                         cwd="/Users/newuser/repos/tixology",env=env,capture_output=True,text=True,timeout=240)
    if ran.returncode:
"""
FIRST_UPGRADE = b"""    import signal

    process = subprocess.Popen(
        ["/Users/newuser/.local/bin/claude", "-p", "--permission-mode", "auto",
         "--no-session-persistence", "--tools", "Read,Grep,Glob,Bash",
         "--allowedTools", "Read", "Grep", "Glob", "Bash(git show *)", "Bash(git diff *)", "Bash(git log *)"],
        cwd="/Users/newuser/repos/tixology", env=env, text=True, start_new_session=True,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    with process.stdin, process.stdout, process.stderr:
        try:
            stdout, _ = process.communicate(prompt, timeout=240)
        except BaseException:
            # The leader can exit while a child still holds the pipes.
            # Signal the owned group before waiting for the leader.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
            # Do not drain pipes after the timeout. An escaped child can hold them.
            raise
    if process.returncode:
"""
NEW = FIRST_UPGRADE.replace(
    b"    import signal\n",
    b"    import signal\n    import time\n",
).replace(
    b"""            # The leader can exit while a child still holds the pipes.
            # Signal the owned group before waiting for the leader.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
""",
    b"""            # Let the reviewer stop tools it started in other groups.
            # Keep the leader unreaped until both group signals are done.
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
            else:
                time.sleep(1)
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                # macOS can report EPERM for a group with only a zombie.
                pass
""",
)
OLD_OUTPUT = b"    raw=ran.stdout.strip()"
NEW_OUTPUT = b"    raw=stdout.strip()"


def upgrade(source):
    functions = [
        node for node in ast.parse(source).body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "assess"
    ]
    if len(functions) != 1 or functions[0].decorator_list:
        raise ValueError("unsupported assess definition")
    function = functions[0]
    lines = source.splitlines(keepends=True)
    start = function.lineno - 1
    end = function.end_lineno
    current = b"".join(lines[start:end])
    if (current.count(NEW) == 1 and current.count(NEW_OUTPUT) == 1
            and sha256(current.replace(NEW, OLD).replace(NEW_OUTPUT, OLD_OUTPUT)).hexdigest()
            == PREDECESSOR):
        return None
    if (current.count(FIRST_UPGRADE) == 1 and current.count(NEW_OUTPUT) == 1):
        current = current.replace(FIRST_UPGRADE, OLD).replace(NEW_OUTPUT, OLD_OUTPUT)
    if sha256(current).hexdigest() != PREDECESSOR or OLD not in current or OLD_OUTPUT not in current:
        raise ValueError("unsupported assess source digest")
    updated = current.replace(OLD, NEW).replace(OLD_OUTPUT, NEW_OUTPUT)
    result = b"".join(lines[:start]) + updated + b"".join(lines[end:])
    compile(result, "listener.py", "exec")
    return result


def install(directory):
    lock = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        mode = os.fstat(lock)
        if mode.st_uid != os.getuid() or mode.st_mode & 0o022:
            raise ValueError("use a review directory owned by this user")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        listener = directory / "listener.py"
        with os.fdopen(os.open(listener, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
            mode = os.fstat(file.fileno())
            if not stat.S_ISREG(mode.st_mode) or mode.st_uid != os.getuid() or mode.st_mode & 0o022:
                raise ValueError("use a regular listener.py owned by this user")
            before = file.read()
        after = upgrade(before)
        if after is None:
            print("Already installed.")
            return
        backup = Path(tempfile.mkdtemp(prefix="review-timeout-backup-", dir=directory))
        saved = backup / listener.name
        saved.write_bytes(before)
        saved.chmod(stat.S_IMODE(mode.st_mode))
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as file:
            staged = Path(file.name)
            try:
                file.write(after)
                os.fchmod(file.fileno(), stat.S_IMODE(mode.st_mode))
                file.close()
                os.replace(staged, listener)
            finally:
                staged.unlink(missing_ok=True)
        print(f"Backup: {saved}")
    finally:
        os.close(lock)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        install(args.directory)
    except (OSError, SyntaxError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
