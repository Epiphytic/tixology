"""Stage the reviewed guardian and launcher changes in a new private directory."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import stat

# This adapter targets one reviewed external guardian layout. Reject drift
# before creating any output. Never install code into an active pool.
BASE = {
    "guardian.py": "4b5434c38aeed70e7cc5efbf87fd66b89879e9d218f4d43d0e8688a8e6381dff",
    "launch.py": "a719476c5ba34d89b9950f967602b30180ea5e2b6c68b3454c57e372685e2d02",
}


def transform(name, source):
    if name == "guardian.py":
        old = "def tick(n,now):\n    slot=root/f'slot-{n}'\n"
        new = old + ("    from scheduler_guard import guardian_owns\n"
                     "    if not guardian_owns(slot):\n        return\n")
    elif name == "launch.py":
        old = "if number>LEGACY_COUNT:\n    lock=lock_launch(slot)\n"
        new = ("from scheduler_guard import lock_guardian_launch\n"
               "lock=lock_guardian_launch(slot)\n"
               "os.set_inheritable(lock.fileno(),True)\n"
               "if number>LEGACY_COUNT:\n")
    else:
        raise ValueError("unexpected scheduler source")
    if source.count(old) != 1 or "scheduler_guard" in source:
        raise ValueError("scheduler source drift")
    output = source.replace(old, new)
    compile(output, name, "exec")
    return output


def stage(pool, target):
    if target.resolve().is_relative_to(pool.resolve()):
        raise ValueError("stage outside the pool")
    prepared = {}
    for name, digest in BASE.items():
        path = pool / name
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError("expected a regular source")
        source = path.read_bytes()
        if sha256(source).hexdigest() != digest:
            raise ValueError("unreviewed scheduler source")
        prepared[name] = transform(name, source.decode()).encode()
    prepared["scheduler_guard.py"] = Path(__file__).with_name("scheduler_guard.py").read_bytes()
    target.mkdir(mode=0o700)
    for name, data in prepared.items():
        with (target / name).open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
        print(sha256(data).hexdigest(), name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pool", type=Path)
    parser.add_argument("target", type=Path)
    args = parser.parse_args()
    stage(args.pool, args.target)
