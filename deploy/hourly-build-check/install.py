"""Install or restore only the hourly supervisor files in a state directory."""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile

from native_pool import HELD_POLICY, KEY, PROFILE, held_policy_source
from supervision import DEV, read_json, write_json

FILES = ("supervision.py", "native_pool.py", "observe.py", "cron-check.py", "check.sh", HELD_POLICY)
CONFIG = "supervision-config.json"


def queue_reader(values):
    origin, project, profile, public_key = values
    if origin != DEV[0]:
        raise ValueError(f"queue reader origin must be {DEV[0]}")
    if project != DEV[1]:
        raise ValueError(f"queue reader project must be {DEV[1]}")
    if not PROFILE.fullmatch(profile):
        raise ValueError("queue reader profile must start with a letter or digit and use at most "
                         "128 ASCII letters, digits, underscores, or hyphens")
    if not KEY.fullmatch(public_key):
        raise ValueError("queue reader public key must have 64 lowercase hexadecimal digits")
    return dict(origin=origin, project=project, profile=profile, public_key=public_key)


def config_exists(path):
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(mode):
        raise ValueError("supervision configuration is a symbolic link")
    if not stat.S_ISREG(mode):
        raise ValueError("supervision configuration must be a regular file")
    return True


def config_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("invalid supervision configuration: duplicate key")
    return fields


def updated_config(path, reader):
    try:
        config = json.loads(path.read_bytes(), object_pairs_hook=config_fields) if config_exists(path) else {}
    except (UnicodeError, json.JSONDecodeError):
        raise ValueError("invalid supervision configuration") from None
    if not isinstance(config, dict):
        raise ValueError("invalid supervision configuration: expected a JSON object")
    if config.get("queue_reader") == reader:
        return None
    return config | {"queue_reader": reader}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def snapshot(target, backup, include_config):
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
    if include_config:
        sha[CONFIG] = None
        if config_exists(target / CONFIG):
            shutil.copy2(target / CONFIG, backup / CONFIG)
            sha[CONFIG] = digest(backup / CONFIG)
    for name in ("observed.json", "observed-post.json", "latest-check.json"):
        if (target / name).is_file() and not (target / name).is_symlink():
            shutil.copy2(target / name, backup / name)
    write_json(backup / "manifest.json", sha)
    return sha


def replace_file(source, dst):
    with tempfile.NamedTemporaryFile(dir=dst.parent, delete=False) as file:
        temporary = Path(file.name)
    try:
        shutil.copy2(source, temporary)
        os.replace(temporary, dst)
    finally:
        temporary.unlink(missing_ok=True)


def replace(target, source, sha, *, policy=None):
    paths = {name: source / name for name in FILES}
    if policy is not None:
        paths[HELD_POLICY] = policy
    for name in FILES:
        if sha[name] is None:
            continue
        if digest(paths[name]) != sha[name]:
            raise ValueError("managed file hash differs")
    for name in FILES:
        dst = target / name
        if sha[name] is None:
            dst.unlink(missing_ok=True)
            continue
        replace_file(paths[name], dst)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--restore", type=Path)
    action.add_argument("--queue-reader", nargs=4, metavar=("ORIGIN", "PROJECT", "PROFILE", "PUBLIC_KEY"),
                        help="set the approved dev queue reader in the supervision configuration")
    args = parser.parse_args()
    try:
        reader = queue_reader(args.queue_reader) if args.queue_reader else None
    except ValueError as error:
        parser.error(str(error))
    os.umask(0o077)
    if reader and args.directory.is_symlink():
        parser.error("state directory is a symbolic link")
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
        source = args.restore.resolve(strict=True) if args.restore else Path(__file__).resolve().parent
        if args.restore:
            wanted = read_json(source / "manifest.json")
            wanted.setdefault(HELD_POLICY, None)
        else:
            wanted = {name: digest(source / name) for name in FILES if name != HELD_POLICY}
            wanted[HELD_POLICY] = digest(held_policy_source())
        restore_config = CONFIG in wanted
        config_path = target / CONFIG
        try:
            if restore_config:
                if args.directory.is_symlink() or args.restore.is_symlink():
                    raise ValueError("state or backup directory is a symbolic link")
                if wanted[CONFIG] is not None and (
                        not config_exists(source / CONFIG) or digest(source / CONFIG) != wanted[CONFIG]):
                    raise ValueError("supervision configuration hash differs")
                config_exists(config_path)
            update = updated_config(config_path, reader) if reader else None
        except ValueError as error:
            parser.error(str(error))
        backup = Path(tempfile.mkdtemp(prefix="hourly-backup-", dir=target))
        before = snapshot(target, backup, include_config=restore_config or update is not None)
        try:
            replace(target, source, wanted, policy=None if args.restore else held_policy_source())
            actual = {name: digest(target / name) if (target / name).exists() else None for name in FILES}
            if any(actual[name] != wanted[name] for name in FILES):
                raise ValueError("installed files differ from source")
            write_json(backup / "installed.json", actual)
            # Commit the configuration last so any earlier failure leaves it in place.
            if update is not None:
                write_json(config_path, update)
            elif restore_config:
                if wanted[CONFIG] is None:
                    config_path.unlink(missing_ok=True)
                else:
                    replace_file(source / CONFIG, config_path)
        except (OSError, KeyError, TypeError, ValueError):
            replace(target, backup, before)
            raise
    print(backup)


if __name__ == "__main__":
    main()
