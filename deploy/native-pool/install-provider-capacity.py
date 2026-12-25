"""Install or restore the registered provider-denial capture and recovery sources."""
import argparse
import ast
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
from tempfile import NamedTemporaryFile, TemporaryDirectory

SOURCE = Path(__file__).resolve().parents[2] / "integrations/native-pool"
HELPER = "provider_capacity.py"
FILES = (HELPER, "recover-slot.py", "guardian.py", "bin/codex")
PATCHES = ("provider-capacity.patch", "provider-denial-capture.patch")


def fingerprint(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"expected a regular file: {path}")
    return [hashlib.sha256(path.read_bytes()).hexdigest(), stat.S_IMODE(info.st_mode)]


def state(directory):
    if (directory / "bin").is_symlink():
        raise ValueError(f"unexpected symlink: {directory / 'bin'}")
    return {name: fingerprint(directory / name) for name in FILES}


def release_digests():
    return {name: fingerprint(SOURCE / name)[0] for name in (HELPER, *PATCHES)}


def snapshot(pool, backup):
    existing = state(pool)
    if existing[HELPER] is not None:
        raise ValueError("provider helper already exists; use the original backup")
    for name in FILES[1:]:
        if existing[name] is None:
            raise ValueError(f"missing {name}")
    with TemporaryDirectory(dir=backup.parent) as tmp:
        staged = Path(tmp) / "backup"
        staged.mkdir(mode=0o700)
        before, after = staged / "before", staged / "after"
        (before / "bin").mkdir(parents=True)
        for name in FILES[1:]:
            shutil.copy2(pool / name, before / name)
        shutil.copytree(before, after)
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env["GIT_CEILING_DIRECTORIES"] = str(staged)
        patches = [str(SOURCE / name) for name in PATCHES]
        subprocess.run(["git", "apply", "--check", *patches], cwd=after, env=env, check=True)
        subprocess.run(["git", "apply", *patches], cwd=after, env=env, check=True)
        for name in FILES[1:]:
            (after / name).chmod(existing[name][1])
        shutil.copyfile(SOURCE / HELPER, after / HELPER)
        (after / HELPER).chmod(0o600)
        wanted = state(after)
        if any(existing[n] == wanted[n] for n in FILES) or state(before) != existing:
            raise ValueError("incomplete provider patch or changed preimage")
        for name in FILES:
            compile((after / name).read_bytes(), name, "exec")
        (staged / "sources.json").write_text(json.dumps(
            {"pool": str(pool), "before": existing, "after": wanted, "release": release_digests()}, sort_keys=True))
        if backup.exists() or backup.is_symlink():
            raise ValueError("backup path already exists")
        staged.rename(backup)


def replace(source, target):
    if not source.exists():
        target.unlink()
        return
    with NamedTemporaryFile(dir=target.parent, delete=False) as tmp:
        temporary = Path(tmp.name)
    try:
        shutil.copy2(source, temporary)
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)


def publish(pool, backup, restore):
    info = backup.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("backup must be a private operator-owned directory")
    manifest = json.loads((backup / "sources.json").read_text())
    before, after = state(backup / "before"), state(backup / "after")
    release = manifest.pop("release")
    if manifest != {"pool": str(pool), "before": before, "after": after}:
        raise ValueError("backup or target no longer matches its verified sources")
    current = state(pool)
    if any(current[n] not in (before[n], after[n]) for n in FILES):
        raise ValueError("operator source changed; keep the original backup and reconcile")
    if not restore and release != release_digests():
        raise ValueError("backup was created with a different provider release")
    wanted, stage = (before, "before") if restore else (after, "after")
    # Publish the module before its consumers. Remove it after restoring all consumers.
    try:
        for name in reversed(FILES) if restore else FILES:
            if current[name] != wanted[name]:
                replace(backup / stage / name, pool / name)
        if state(pool) != wanted:
            raise ValueError("provider publication differs from the backup")
    except BaseException:
        observed = state(pool)
        if any(observed[n] not in (before[n], after[n]) for n in FILES):
            raise ValueError("unexpected concurrent source change; preserve backup for reconciliation")
        for name in FILES if current[HELPER] else reversed(FILES):
            if observed[name] != current[name]:
                previous = "before" if current[name] == before[name] else "after"
                replace(backup / previous / name, pool / name)
        raise


def update(pool, backup, restore):
    if backup == pool or backup.is_relative_to(pool) or pool.is_relative_to(backup):
        raise ValueError("keep the backup outside the live pool")
    fd = os.open(pool / "guardian.lock", os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb+") as lock:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise ValueError("unexpected guardian lock")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("guardian is running; allow its normal stop to finish") from error
        if not restore:
            dependency = pool / "expired_reassignment.py"
            if fingerprint(dependency) is None:
                raise ValueError("missing expired_reassignment.py")
            functions = {x.name for x in ast.parse(dependency.read_bytes()).body
                         if isinstance(x, ast.FunctionDef)}
            if not {"retired", "activity_settled"} <= functions:
                raise ValueError("incompatible expired_reassignment.py")
        if not backup.exists() and not restore:
            snapshot(pool, backup)
        publish(pool, backup, restore)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pool", type=Path)
    parser.add_argument("backup", type=Path)
    parser.add_argument("--restore", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    update(args.pool.resolve(strict=True), args.backup.parent.resolve(strict=True) / args.backup.name, args.restore)
