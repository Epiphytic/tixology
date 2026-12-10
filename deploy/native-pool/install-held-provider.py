"""Install the reviewed held provider sources while all pool workers are stopped."""
import argparse
from contextlib import ExitStack
import fcntl
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().parents[2] / "integrations/native-pool"
RUNTIME = ("launch.py", "rollover.py", "bin/codex")
MODULE = "held_provider.py"
AUTHORIZATION = "held-provider-authorization.json"
SCRIPTS = SOURCE.parent / "agent-turn/scripts"
TRANSPORT = ("agent-launch.py", "codex_preflight.py")
SNAPSHOT = ".held-provider-rollback"
spec = spec_from_file_location("detached_installer", Path(__file__).with_name("install-detached-reassignment.py"))
installer = module_from_spec(spec)
spec.loader.exec_module(installer)


def check_slot(pool, approval, rollback):
    destination = approval["destination"]
    number = approval["original_slot"]
    signer = approval["signer"]
    binary = Path(approval["binary"])
    if (set(approval) != {"destination", "original_slot", "generation", "signer", "operation",
                         "ticket", "binary", "transport"}
            or not re.fullmatch(r"slot-[1-9][0-9]*", destination) or type(number) is not int or number < 1
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", approval["ticket"])
            or not all(re.fullmatch(r"[a-f0-9]{64}", key) for key in (signer, approval["generation"],
                                                                  approval["operation"]))
            or not binary.is_absolute()):
        raise ValueError("invalid exact held provider authorization")
    slot = pool / destination
    directories = (slot, pool / "bin")
    if not rollback:
        transport = {name: sha256((SCRIPTS / name).read_bytes()).hexdigest() for name in TRANSPORT}
        if (approval["transport"] != transport or binary.resolve(strict=True) != binary
                or not os.access(binary, os.X_OK)):
            raise ValueError("invalid held provider transport or scoped binary")
        roster = pool / "builder-roster.json"
        capacity = json.loads(roster.read_text())["builder_capacity"] if os.path.lexists(roster) else 3
        if type(capacity) is not int or capacity not in (3, 5) or not number <= capacity < int(destination[5:]):
            raise ValueError("held provider requires a roster origin and an isolated destination")
        directories += (pool / f"slot-{number}",)
    for directory in directories:
        if directory.resolve(strict=True) != directory or not directory.is_dir():
            raise ValueError("unexpected held provider directory")
    info = slot.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("held provider destination must be private and owned by the installer")
    return slot


def require_stopped(pool, slot):
    for marker in pool.glob("slot-*/supervisor.pid"):
        if marker.parent.resolve() != marker.parent:
            raise ValueError("unexpected slot directory")
        current = installer.source_file(marker)
        if current is None or not re.fullmatch(rb"[1-9][0-9]*\n", current[0]):
            raise ValueError("unexpected supervisor PID")
        group = int(current[0])
        if group <= 1:
            raise ValueError("unexpected supervisor group")
        try:
            os.killpg(group, 0)
        except ProcessLookupError:
            try:
                os.kill(group, 0)
            except ProcessLookupError:
                continue
        raise ValueError(f"{marker.parent.name} still pins shared launch and provider sources")
    if any(os.path.lexists(slot / name) for name in (
            "supervisor.pid", "held-provider-supervisor.json", "detached-reassignment-launch.json",
            "detached-reassignment-reservation.json")):
        raise ValueError("reconcile the destination launch evidence before changing its sources")


def lock_slot_launches(pool, stack):
    for path in sorted(pool.glob("slot-*/launch.lock")):
        if path.parent.resolve() != path.parent:
            raise ValueError("unexpected slot directory")
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
        lock = stack.enter_context(os.fdopen(fd, "rb+"))
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError("unexpected slot launch lock")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError(f"{path.parent.name} launch lock is held") from error


def candidate(pool, before, approval, preimages):
    if before[0] is not None or before[-1] is not None or set(preimages) != set(RUNTIME):
        raise ValueError("unexpected installed held provider sources")
    with tempfile.TemporaryDirectory(dir=pool) as temporary:
        stage = Path(temporary)
        (stage / "bin").mkdir()
        for name, item in zip(RUNTIME, before[1:-1]):
            if item is None or sha256(item[0]).hexdigest() != preimages[name]:
                raise ValueError(f"unapproved held provider preimage: {name}")
            mode = item[1]
            if mode & 0o7022 or (name == "bin/codex" and not mode & 0o100):
                raise ValueError(f"unexpected held provider source mode: {name}")
            (stage / name).write_bytes(item[0])
        env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        subprocess.run(["git", "apply", str(SOURCE / "held-provider.patch")], cwd=stage,
                       env={**env, "GIT_CEILING_DIRECTORIES": str(pool)},
                       check=True, stdin=subprocess.DEVNULL, timeout=10)
        updated = tuple(((stage / name).read_bytes(), before[index][1])
                        for index, name in enumerate(RUNTIME, start=1))
    helper = (SOURCE / MODULE).read_bytes()
    for index, (content, _) in enumerate(((helper, 0o600), *updated)):
        compile(content, (MODULE, *RUNTIME)[index], "exec")
    return ((helper, 0o600), *updated, (json.dumps(approval, sort_keys=True).encode() + b"\n", 0o600))


def snapshot(path, expected_paths):
    item = installer.source_file(path)
    if item is None:
        return None
    info = path.lstat()
    digest, _, payload = item[0].partition(b"\n")
    if (info.st_uid != os.getuid() or item[1] != 0o600 or digest != sha256(payload).hexdigest().encode()):
        raise ValueError("invalid held provider rollback snapshot")
    names, phase, before, after = json.loads(payload)
    if names != expected_paths or phase not in ("installing", "installed", "rolling-back"):
        raise ValueError("rollback snapshot belongs to a different destination or phase")

    def decode(records):
        if len(records) != len(names):
            raise ValueError("invalid held provider rollback file count")
        return tuple(None if record is None else (bytes.fromhex(record[0]), record[1]) for record in records)

    return phase, decode(before), decode(after)


def record_snapshot(path, names, phase, before, after):
    def encode(items):
        return [None if item is None else (item[0].hex(), item[1]) for item in items]

    payload = json.dumps([names, phase, encode(before), encode(after)]).encode()
    installer.replace(path, sha256(payload).hexdigest().encode() + b"\n" + payload, 0o600)


def update(pool, approval, preimages, rollback):
    slot = check_slot(pool, approval, rollback)
    require_stopped(pool, slot)
    with ExitStack() as locks:
        directory = os.open(pool, os.O_RDONLY | os.O_DIRECTORY)
        locks.callback(os.close, directory)
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        lock_slot_launches(pool, locks)
        require_stopped(pool, slot)
        publish(pool, slot, approval, preimages, rollback)


def publish(pool, slot, approval, preimages, rollback):
    if not rollback and any(os.path.lexists(pool / name) for name in
                            (".held-alias-rollback", "launch-held.py", "held-bin/codex")):
        raise ValueError("finish the held alias rollback before installing shared sources")
    names = [MODULE, *RUNTIME, str((slot / AUTHORIZATION).relative_to(pool))]
    paths = [pool / name for name in names]
    current = tuple(installer.source_file(path) for path in paths)
    ledger = pool / SNAPSHOT
    saved = snapshot(ledger, names)
    if saved is None:
        if rollback:
            raise ValueError("no held provider installation to roll back")
        before, after = current, candidate(pool, current, approval, preimages)
        phase = "installing"
        record_snapshot(ledger, names, phase, before, after)
    else:
        phase, before, after = saved
        if json.loads(after[-1][0]) != approval:
            raise ValueError("held provider rollback authorization differs")
        allowed = (after,) if phase == "installed" else tuple(
            after[:count] + before[count:] for count in range(len(paths) + 1)
        )
        if current not in allowed:
            raise ValueError("held provider source drift")
        if not rollback and (phase == "rolling-back" or candidate(pool, before, approval, preimages) != after):
            raise ValueError("finish rollback before installing another held provider package")
    if rollback:
        record_snapshot(ledger, names, "rolling-back", before, after)
    target = before if rollback else after
    changes = list(zip(paths, current, target))
    for path, old, new in reversed(changes) if rollback else changes:
        if old != new:
            if new is None:
                path.unlink()
                installer.sync_directory(path.parent)
            else:
                installer.replace(path, *new)
    if tuple(installer.source_file(path) for path in paths) != target:
        raise ValueError("held provider installation verification failed")
    if rollback:
        ledger.unlink()
        installer.sync_directory(pool)
    else:
        record_snapshot(ledger, names, "installed", before, after)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pool", type=Path)
    parser.add_argument("--authorization", required=True, type=Path)
    parser.add_argument("--preimages", type=Path)
    parser.add_argument("--rollback", action="store_true")
    args = parser.parse_args()
    if args.preimages is None and not args.rollback:
        parser.error("--preimages is required for installation")
    try:
        pool = args.pool.resolve(strict=True)
        approval = json.loads(args.authorization.read_text())
        preimages = None if args.rollback else json.loads(args.preimages.read_text())
        with os.fdopen(os.open(pool / "guardian.lock", os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)) as lock:
            info = os.fstat(lock.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                raise ValueError("unexpected guardian lock")
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            update(pool, approval, preimages, args.rollback)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Held provider installation refused: {error}\n")


if __name__ == "__main__":
    main()
