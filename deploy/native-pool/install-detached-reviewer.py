"""Install or restore detached review software while both listeners are stopped."""
import argparse
import ast
from contextlib import ExitStack
import fcntl
from hashlib import sha256
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

DEPLOY = Path(__file__).resolve().parent
PACKAGE = DEPLOY.parents[1] / "integrations/native-pool"
IMPLEMENTATION = "review/implementation.py"
ROUTER = "review/project-routing-listener.py"
HELPER = "review/detached_reviewer.py"
CONFIG = "review/detached-review-archive.json"
FILES = (HELPER, CONFIG, ROUTER, IMPLEMENTATION)
BASE_ROUTER = "1b1157cad194cfe76b102affdf5b77ae5cfdd22a4c6ac115546f4a377862b0e7"

FIVE_SLOT_ROUTER = "22d5d147135e8b85eb955eb9f9618b50ec98cab0b54e61365969bf0a7dba46fc"


def snapshot(source, target):
    (target / "review").mkdir(exist_ok=True)
    for name in FILES:
        path = source / name
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise ValueError(f"expected regular source file: {name}")
        if path.is_file():
            shutil.copy2(path, target / name)
        elif name in (IMPLEMENTATION, ROUTER):
            raise ValueError(f"missing required source file: {name}")


def install(stage, pool, checkpoint_parent, verification_image, sandbox_workspace):
    if not re.fullmatch(r"[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}", verification_image or ""):
        raise ValueError("set --verification-image to a digest-pinned local image")
    if sandbox_workspace is None:
        raise ValueError("set --sandbox-workspace to the private directory shared with the test VM")
    sandbox_workspace = sandbox_workspace.resolve(strict=True)
    workspace_stat = sandbox_workspace.stat()
    if (not sandbox_workspace.is_dir() or workspace_stat.st_uid != os.getuid()
            or workspace_stat.st_mode & 0o077):
        raise ValueError("sandbox workspace must be a private directory owned by the installer")
    for protected in (pool, checkpoint_parent):
        if (sandbox_workspace == protected or sandbox_workspace.is_relative_to(protected)
                or protected.is_relative_to(sandbox_workspace)):
            raise ValueError("sandbox workspace must be separate from the pool and the checkpoint archive")
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["GIT_CEILING_DIRECTORIES"] = str(stage.parent)
    def apply(name, *, reverse=False, check=False):
        command = ["git", "apply"]
        if reverse:
            command.append("--reverse")
        if check:
            command.append("--check")
        return subprocess.run(command + [str(DEPLOY / name)], cwd=stage, env=env,
                              capture_output=check, check=not check).returncode == 0

    implementation = ast.parse((stage / IMPLEMENTATION).read_bytes())
    if not any(isinstance(node, ast.Import) and any(
            alias.name == "sys" and alias.asname is None for alias in node.names
    ) for node in implementation.body):
        apply("detached-review-legacy-import.patch")

    linked_history = "detached-review-linked-history.patch"
    if apply(linked_history, reverse=True, check=True):
        apply(linked_history, reverse=True)
    isolation = "detached-review-isolation.patch"
    detached = "detached-reviewer.patch"
    if apply(isolation, reverse=True, check=True):
        apply(isolation, reverse=True)
    if not apply(detached, reverse=True, check=True):
        apply(detached)
    apply(isolation)
    apply(linked_history)

    router_path = stage / ROUTER
    routing_patch = "detached-review-router.patch"
    if apply(routing_patch, reverse=True, check=True):
        apply(routing_patch, reverse=True)
    if sha256(router_path.read_bytes()).hexdigest() not in (BASE_ROUTER, FIVE_SLOT_ROUTER):
        raise ValueError("routing listener differs from the reviewed installation baselines")
    apply(routing_patch)
    shutil.copyfile(PACKAGE / "detached_reviewer.py", stage / HELPER)
    (stage / CONFIG).write_text(json.dumps({
        "checkpoint_parent": str(checkpoint_parent),
        "verification_image": verification_image,
        "sandbox_workspace": str(sandbox_workspace),
    }) + "\n")
    for name in (HELPER, CONFIG):
        (stage / name).chmod(0o600)


def publish(source, pool, staging):
    snapshot(source, staging)
    for name in FILES:
        staged = staging / name
        if staged.exists():
            staged.replace(pool / name)
        else:
            (pool / name).unlink(missing_ok=True)


def update(pool, backup, *, checkpoint_parent=None, verification_image=None, sandbox_workspace=None, restore=None):
    with ExitStack() as locks, TemporaryDirectory(dir=pool, prefix=".detached-reviewer-") as tmp:
        for name in ("review/implementation/listener.lock", "review/project-routing/routing-lock"):
            handle = locks.enter_context((pool / name).open("a"))
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        work = Path(tmp)
        stage, pending, rollback = (work / name for name in ("source", "publish", "rollback"))
        for parent in (stage, pending, rollback):
            parent.mkdir()
        snapshot(restore or pool, stage)
        if restore is None:
            install(stage, pool, checkpoint_parent.resolve(strict=True), verification_image, sandbox_workspace)
        for name in (HELPER, ROUTER, IMPLEMENTATION):
            if (stage / name).exists():
                compile((stage / name).read_bytes(), name, "exec")
        backup.mkdir(mode=0o700)
        snapshot(pool, backup)
        try:
            publish(stage, pool, pending)
        except OSError:
            publish(backup, pool, rollback)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pool", type=Path)
    parser.add_argument("backup", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--checkpoint-parent", type=Path)
    mode.add_argument("--restore", type=Path)
    parser.add_argument("--verification-image")
    parser.add_argument("--sandbox-workspace", type=Path)
    args = parser.parse_args()
    update(args.pool.resolve(), args.backup.resolve(),
           checkpoint_parent=args.checkpoint_parent, verification_image=args.verification_image,
           sandbox_workspace=args.sandbox_workspace, restore=args.restore)


if __name__ == "__main__":
    main()
