"""Install or restore only the hourly supervisor files in a state directory."""

import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import shutil
import stat
import tempfile

from supervision import read_json, write_json

FILES = ("supervision.py", "native_pool.py", "observe.py", "cron-check.py", "check.sh")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def snapshot(target, backup):
    sha = {}
    for name in FILES:
        path = target / name
        if path.is_symlink():
            raise ValueError("managed file is a symbolic link")
        if path.exists():
            shutil.copy2(path, backup / name)
            sha[name] = digest(backup / name)
        else:
            sha[name] = None
    for name in ("observed.json", "observed-post.json", "latest-check.json"):
        if (target / name).is_file() and not (target / name).is_symlink():
            shutil.copy2(target / name, backup / name)
    write_json(backup / "manifest.json", sha)
    return sha


def replace(target, source, sha):
    for name in FILES:
        if sha[name] is None:
            continue
        if digest(source / name) != sha[name]:
            raise ValueError("managed file hash differs")
    for name in FILES:
        dst = target / name
        if sha[name] is None:
            dst.unlink(missing_ok=True)
            continue
        with tempfile.NamedTemporaryFile(dir=target, delete=False) as file:
            temporary = Path(file.name)
        try:
            shutil.copy2(source / name, temporary)
            os.replace(temporary, dst)
        finally:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--restore", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    target = args.directory.resolve(strict=True)
    mode = target.stat()
    if not stat.S_ISDIR(mode.st_mode) or mode.st_uid != os.getuid() or mode.st_mode & 0o022:
        parser.error("use a state directory owned by this user")
    with os.fdopen(os.open(target / "supervisor.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600),
                   "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.error("the hourly check is running")
        backup = Path(tempfile.mkdtemp(prefix="hourly-backup-", dir=target))
        before = snapshot(target, backup)
        source = args.restore.resolve(strict=True) if args.restore else Path(__file__).resolve().parent
        wanted = read_json(source / "manifest.json") if args.restore else {
            name: digest(source / name) for name in FILES
        }
        try:
            replace(target, source, wanted)
            actual = {name: digest(target / name) if (target / name).exists() else None for name in FILES}
            if actual != wanted:
                raise ValueError("installed files differ from source")
            write_json(backup / "installed.json", actual)
        except (OSError, KeyError, TypeError, ValueError):
            replace(target, backup, before)
            raise
    print(backup)


if __name__ == "__main__":
    main()
