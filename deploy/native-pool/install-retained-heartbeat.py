"""Install or restore the retained heartbeat recovery patch."""

import argparse
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import stat
import subprocess
from tempfile import NamedTemporaryFile, TemporaryDirectory

PATCH = Path(__file__).resolve().parents[2] / "integrations/native-pool/retained-heartbeat.patch"
BEFORE = "e157ce0971178bef4f8378adc69e6613b44f3dc38d19408bd3742d487307bf6a"
AFTER = "7d72d133bcaaeca6310e78db466e3561da9d5c7682f0307ed2632be48b8b191d"
TARGET = "recover-slot.py"


def open_owned(path, mode="rb"):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    file = os.fdopen(descriptor, mode)
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        file.close()
        raise ValueError(f"expected a regular operator-owned file: {path}")
    return file


def read_source(path):
    with open_owned(path) as file:
        return file.read(), stat.S_IMODE(os.fstat(file.fileno()).st_mode)


def patched(source, name):
    with TemporaryDirectory() as scratch:
        stage = Path(scratch) / name
        stage.write_bytes(source)
        env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        env["GIT_CEILING_DIRECTORIES"] = str(stage.parent.parent)
        subprocess.run(["git", "apply", str(PATCH)], cwd=scratch, env=env, check=True)
        updated = stage.read_bytes()
    if sha256(updated).hexdigest() != AFTER:
        raise ValueError("patched recovery source does not match the expected digest")
    compile(updated, name, "exec")
    return updated


def replace_source(target, source, mode):
    with NamedTemporaryFile(dir=target.parent, delete=False) as file:
        staged = Path(file.name)
        try:
            file.write(source)
            os.fchmod(file.fileno(), mode)
            file.close()
            os.replace(staged, target)
        finally:
            staged.unlink(missing_ok=True)


def update(pool, backup, restore):
    if backup == pool or backup.is_relative_to(pool) or pool.is_relative_to(backup):
        raise ValueError("keep the backup outside the pool")
    source = pool / TARGET
    with open_owned(pool / "guardian.lock") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("guardian is running; allow its normal stop to finish") from error

        current, mode = read_source(source)
        digest = sha256(current).hexdigest()
        if digest not in (BEFORE, AFTER):
            raise ValueError("operator source changed; reconcile before install or restore")

        updated = patched(current, TARGET) if digest == BEFORE and not restore else None
        if not backup.exists() and not backup.is_symlink() and updated is not None:
            with TemporaryDirectory(dir=backup.parent) as scratch:
                staged = Path(scratch) / "backup"
                staged.mkdir(mode=0o700)
                replace_source(staged / TARGET, current, mode)
                staged.rename(backup)

        info = backup.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("backup must be a private operator-owned directory")
        saved, saved_mode = read_source(backup / TARGET)
        if sha256(saved).hexdigest() != BEFORE or saved_mode != mode:
            raise ValueError("backup does not match the original recovery source and mode")
        wanted = saved if restore else updated
        if wanted is not None and wanted != current:
            if read_source(source) != (current, mode):
                raise ValueError("operator source changed during staging")
            replace_source(source, wanted, mode)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pool", type=Path)
    parser.add_argument("backup", type=Path)
    parser.add_argument("--restore", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        update(args.pool.resolve(strict=True),
               args.backup.parent.resolve(strict=True) / args.backup.name, args.restore)
    except (OSError, SyntaxError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")
