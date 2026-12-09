"""Install or restore native builder roster sources while pool readers are stopped."""
import argparse
from contextlib import ExitStack
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

DEPLOY = Path(__file__).resolve().parent
PACKAGE = DEPLOY.parents[1] / "integrations/native-pool"
sys.path.insert(0, str(PACKAGE))
from builder_roster import EXPANDED_COUNT, LEGACY_COUNT, NEW_IDENTITY, ROSTER, lock_launch

PATCHED = (
    "guardian.py", "bin/codex", "launch.py", "rollover.py",
    "monitor/observe.py", "monitor/sentry.py", "review/implementation.py",
    "monitor/slot_capacity.py", "review/project-routing-listener.py",
)
HELPER = "builder_roster.py"
SOURCES = (*PATCHED, HELPER)
SELECTIONS = tuple(
    Path(f"slot-{number}") / "guardian-identity-selection.json"
    for number in range(LEGACY_COUNT + 1, EXPANDED_COUNT + 1)
)
# Publish the helper first and capacity last. Restore in the opposite order.
PUBLICATION = (Path(HELPER), *sorted((*map(Path, PATCHED), *SELECTIONS)), Path(ROSTER))
LOCKS = (
    "guardian.lock", "monitor/monitor.lock", "monitor/sentry.lock",
    "review/implementation/listener.lock", "review/project-routing/routing-lock",
)
SCOPES = {
    ("task", "/task/", ("read",)), ("task", "/task/", ("claim",)),
    ("task", "/task/", ("suggest",)), ("spec", "/spec/", ("read",)),
    ("spec", "/spec/", ("suggest",)),
}
GIT_ENV = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}


def read(path):
    return json.loads(path.read_text())


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data) + "\n")


def check_enrollment(slot, owner):
    proof = read(slot / "provision-five.json")
    grants = proof["result"]["grants"]
    scopes = {(g["tree"], g["branch"], tuple(g["actions"])) for g in grants}
    if (not proof["operation"] or proof["identity"]["public_key"] != owner
            or len(grants) != len(SCOPES) or scopes != SCOPES
            or any(g["recipient"] != owner or g["delegable"] is not False
                   or g["revoked_at"] is not None for g in grants)):
        raise ValueError(f"{slot.name} lacks the expected provisioning receipt")
    return proof["operation"]


def validate(pool):
    owners, trees, keepers, operations, archives = set(), set(), set(), set(), set()
    common_dir = None
    for number in range(1, EXPANDED_COUNT + 1):
        slot = pool / f"slot-{number}"
        work = slot / "work"
        if slot.resolve() != slot or work.resolve() != work:
            raise ValueError("builder slot or worktree is a symbolic link")
        selection = slot / "guardian-identity-selection.json"
        if number <= LEGACY_COUNT:
            default = "identity-d.json" if number == 1 else "identity-c.json"
            name = read(selection)["identity"] if selection.exists() else default
        else:
            name = NEW_IDENTITY
        if not re.fullmatch(r"identity-[\w-]+\.json", name):
            raise ValueError("invalid builder identity pointer name")
        pointer = slot / name
        if pointer.resolve() != pointer:
            raise ValueError("builder identity pointer is a symbolic link")
        owner = read(pointer)["public_key"]
        if not re.fullmatch(r"[0-9a-f]{64}", owner) or owner in owners:
            raise ValueError("invalid or duplicate builder signer")
        owners.add(owner)
        tree, common = subprocess.check_output(
            ["git", "rev-parse", "--path-format=absolute", "--absolute-git-dir", "--git-common-dir"],
            cwd=work, env=GIT_ENV, text=True, timeout=10,
        ).splitlines()
        if common_dir is None:
            common_dir = common
        if tree in trees or common != common_dir or Path(tree).parent != Path(common) / "worktrees":
            raise ValueError("expected distinct linked worktrees of one repository")
        trees.add(tree)
        keeper = int((slot / "keeper.pid").read_text())
        if keeper <= 1 or keeper in keepers:
            raise ValueError("invalid or duplicate keeper PID")
        keepers.add(keeper)
        if number > LEGACY_COUNT:
            operation = check_enrollment(slot, owner)
            if operation in operations:
                raise ValueError("duplicate builder provisioning operation")
            operations.add(operation)
            plugin = read(slot / "plugin-runtime.json")
            detached = read(slot / "detached-review-runtime.json")
            archive = Path(detached["checkpoint_archive"])
            info = archive.stat()
            if (plugin["version"] != "0.12.0"
                    or plugin["source"] != detached["reviewed_deployed_source"]
                    or archive.resolve() != archive or not archive.is_dir()
                    or info.st_uid != os.getuid() or info.st_mode & 0o077
                    or archive in archives):
                raise ValueError("expected the approved detached runtime and a distinct private archive")
            archives.add(archive)
        elif (slot / "detached-review-runtime.json").exists():
            archives.add(Path(read(slot / "detached-review-runtime.json")["checkpoint_archive"]).resolve())


def save(source, dest):
    if source.is_symlink() or (source.exists() and not source.is_file()):
        raise ValueError(f"expected regular file at {source}")
    if source.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, dest)


def create_transaction(pool, transaction):
    if (pool / ROSTER).exists():
        raise ValueError("use the existing roster transaction")
    with TemporaryDirectory(dir=pool, prefix=".builder-roster-stage.") as tmp:
        journal = Path(tmp) / "transaction"
        before, after = journal / "before", journal / "after"
        for name in SOURCES:
            save(pool / name, before / name)
        shutil.copytree(before, after)
        for name in PATCHED:
            if not (after / name).is_file():
                raise ValueError(f"required installed source is missing: {name}")
        # Some patch implementations create executable .orig files on an offset match.
        patched = Path(tmp) / "patched"
        shutil.copytree(before, patched)
        with (DEPLOY / "builder-roster.patch").open() as patch:
            subprocess.run(["patch", "--batch", "--forward", "--fuzz=0", "--no-backup-if-mismatch", "-p1"], cwd=patched, stdin=patch, check=True)
        for name in PATCHED:
            shutil.copy2(patched / name, after / name)
        shutil.copyfile(PACKAGE / HELPER, after / HELPER)
        for name in SOURCES:
            file = after / name
            compile(file.read_bytes(), name, "exec")

        for name in SELECTIONS:
            save(pool / name, before / name)
            selection = {"identity": NEW_IDENTITY}
            if (before / name).exists() and read(before / name) != selection:
                raise ValueError("new slot already selects a different identity")
            write(after / name, selection)
        write(after / ROSTER, {"builder_capacity": EXPANDED_COUNT})
        journal.rename(transaction)


def content(path):
    if path.is_symlink():
        raise ValueError(f"unexpected symbolic link: {path}")
    return (path.read_bytes(), path.stat().st_mode & 0o777) if path.exists() else None


def apply_transaction(pool, transaction, restore):
    before, after = transaction / "before", transaction / "after"
    if read(after / ROSTER) != {"builder_capacity": EXPANDED_COUNT}:
        raise ValueError("invalid builder roster transaction")
    names = PUBLICATION[::-1] if restore else PUBLICATION
    for name in PATCHED:
        if not (before / name).is_file():
            raise ValueError(f"missing original roster file: {name}")
    for name in names:
        if not (after / name).is_file():
            raise ValueError(f"missing staged roster file: {name}")
        if content(pool / name) not in (content(before / name), content(after / name)):
            raise ValueError(f"installed source changed since transaction: {name}")
    source = before if restore else after
    with TemporaryDirectory(dir=pool, prefix=".builder-roster-publish.") as tmp:
        for name in names:
            target = pool / name
            if content(target) == content(source / name):
                continue
            if (source / name).exists():
                staged = Path(tmp) / "file"
                shutil.copy2(source / name, staged)
                staged.replace(target)
            else:
                target.unlink()


def install(pool, restore):
    with ExitStack() as locks:
        for name in LOCKS:
            lock = locks.enter_context((pool / name).open("a"))
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        transaction = pool / ".builder-roster-transaction"
        if restore:
            for number in range(LEGACY_COUNT + 1, EXPANDED_COUNT + 1):
                slot = pool / f"slot-{number}"
                locks.enter_context(lock_launch(slot))
                pid_path = slot / "supervisor.pid"
                if pid_path.exists():
                    pid = int(pid_path.read_text())
                    if pid <= 1:
                        raise ValueError("invalid recorded supervisor PID")
                    try:
                        os.killpg(pid, 0)
                    except ProcessLookupError:
                        pass
                    else:
                        raise ValueError(f"stop and drain {slot.name} before rollback")
        else:
            validate(pool)
            if not transaction.exists():
                create_transaction(pool, transaction)
            for number in range(LEGACY_COUNT + 1, EXPANDED_COUNT + 1):
                (pool / f"slot-{number}" / "loop").mkdir(mode=0o700, exist_ok=True)
        apply_transaction(pool, transaction, restore)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pool", type=Path)
    parser.add_argument("--restore", action="store_true", help="restore the saved three-slot sources after draining")
    args = parser.parse_args()
    os.umask(0o077)
    install(args.pool.resolve(), args.restore)


if __name__ == "__main__":
    main()
