"""Run a foreground verification command in a private checkout of one commit.

A descendant that calls setsid can leave the process group. A bounded cleanup
retry can remove a late write. It does not identify or stop the writer.
"""
import argparse
import errno
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time


REMOVE_ATTEMPTS = 3
REMOVE_DELAY = 0.05
remove_tree = shutil.rmtree


class Interrupted(Exception):
    pass


def stop_group(child):
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        if sys.platform != "darwin":
            raise
        # Darwin can return EPERM for a group with only unreaped exits.
        members = subprocess.check_output(["ps", "-axo", "pgid=,stat="], text=True)
        for group, status in (line.split() for line in members.splitlines()):
            if int(group) == child.pid and not status.startswith("Z"):
                raise


class Commands:
    def __init__(self):
        self.child = None
        self.interrupted = None

    def on_signal(self, signum, _frame):
        if self.interrupted:
            return
        self.interrupted = signum
        if self.child is not None:
            stop_group(self.child)

    def run(self, args, *, cwd, env, capture=False, check=True):
        if self.interrupted:
            raise Interrupted
        with subprocess.Popen(
            args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else None,
            text=True, start_new_session=True,
        ) as child:
            self.child = child
            try:
                if self.interrupted:
                    stop_group(child)
                output = child.stdout.read() if capture else ""
                # Keep the group leader reserved until the group is signaled.
                os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOWAIT)
            finally:
                stop_group(child)
                self.child = None
        if self.interrupted:
            raise Interrupted
        if check and child.returncode:
            raise subprocess.CalledProcessError(child.returncode, args)
        return (output or "").strip(), child.returncode


def checkout_identity(root, *, fd=None):
    info = os.lstat(root) if fd is None else os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise OSError(errno.EPERM, "checkout root identity changed", root)
    return info.st_dev, info.st_ino


def repair_read_only_parent(root, identity, operation, path, error):
    path = Path(path)
    if error.errno != errno.EACCES or operation not in (os.unlink, os.rmdir) or path == root:
        raise error

    # Change only the containing directory. A file can be a link to data
    # outside the checkout. Open each directory with symlink following off.
    relative = path.relative_to(root)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root, flags)
    try:
        if checkout_identity(root, fd=fd) != identity:
            raise OSError(errno.EPERM, "checkout root identity changed", root)
        for part in relative.parts[:-1]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        parent = os.fstat(fd)
        needed = stat.S_IWUSR | stat.S_IXUSR
        if parent.st_uid != os.geteuid() or parent.st_mode & needed == needed:
            raise error
        os.fchmod(fd, stat.S_IMODE(parent.st_mode) | needed)
        operation(relative.name, dir_fd=fd)
    finally:
        os.close(fd)


def remove_checkout(root, identity, sleep):
    def onerror(operation, path, exc_info):
        repair_read_only_parent(root, identity, operation, path, exc_info[1])

    for attempt in range(REMOVE_ATTEMPTS):
        try:
            current = checkout_identity(root)
        except FileNotFoundError:
            return
        if current != identity:
            raise OSError(errno.EPERM, "checkout root identity changed", root)
        try:
            remove_tree(root, onerror=onerror)
        except OSError as error:
            if error.errno != errno.ENOTEMPTY or attempt + 1 == REMOVE_ATTEMPTS:
                raise
            sleep(REMOVE_DELAY)
        else:
            return


def verify(commands, ref, args):
    env = {
        key: value for key, value in os.environ.items()
        if not key.startswith(("GIT_", "TIXOLOGY_")) and key != "CARGO_TARGET_DIR"
    }
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0")
    source, _ = commands.run(
        ["git", "rev-parse", "--show-toplevel"], cwd=Path.cwd(), env=env, capture=True,
    )
    head, _ = commands.run(
        ["git", "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"],
        cwd=source, env=env, capture=True,
    )
    object_format, _ = commands.run(
        ["git", "rev-parse", "--show-object-format"], cwd=source, env=env, capture=True,
    )
    root = Path(tempfile.mkdtemp(prefix="tix-disposable-checkout-"))
    identity = checkout_identity(root)
    status = 0
    try:
        tree = root / "source"
        scratch = root / "tmp"
        tree.mkdir()
        scratch.mkdir()
        env["TMPDIR"] = str(scratch)
        for git_args in (
            ["init", "--quiet", "--template=", f"--object-format={object_format}"],
            ["fetch", "--quiet", "--no-tags", "--no-recurse-submodules", str(source), head],
            ["checkout", "--quiet", "--detach", head],
        ):
            commands.run(["git", *git_args], cwd=tree, env=env)
        print(f"Verifying {head}", file=sys.stderr, flush=True)
        _, status = commands.run(args, cwd=tree, env=env, check=False)
    finally:
        try:
            remove_checkout(root, identity, time.sleep)
        except OSError as error:
            print(f"Disposable checkout cleanup failed for {root}: {error}", file=sys.stderr)
            status = status or 1
    return 128 - status if status < 0 else status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ref")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    options = parser.parse_args()
    if not options.command:
        parser.error("provide a command after --")
    commands = Commands()
    for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, commands.on_signal)
    try:
        status = verify(commands, options.ref, options.command)
    except Interrupted:
        status = 0
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"Disposable checkout for {options.ref!r}: {error}", file=sys.stderr)
        status = 1
    return 128 + commands.interrupted if commands.interrupted else status


if __name__ == "__main__":
    raise SystemExit(main())
