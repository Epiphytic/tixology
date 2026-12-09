"""Install or restore reviewer registration sources while both roles are stopped."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

DEPLOY = Path(__file__).resolve().parent
PACKAGE = DEPLOY.parents[1] / "integrations/native-pool"
SCRIPTS = ("review/implementation.py", "review/restart-role.py", "monitor/observe.py")
HELPERS = ("review/reviewer_registration.py", "review/slot_capacity.py")
PATHS = (*HELPERS, *SCRIPTS)


def save(pool, target):
    for name in PATHS:
        source = pool / name
        if source.is_symlink() or (source.exists() and not source.is_file()):
            raise ValueError(f"expected a regular file at {source}")
        if source.is_file():
            output = target / name
            output.parent.mkdir(exist_ok=True)
            shutil.copy2(source, output)
        elif name in SCRIPTS:
            raise ValueError(f"required source is missing: {source}")


def publish(source, pool, staging):
    save(source, staging)
    for name in PATHS:
        if (staging / name).exists():
            (staging / name).replace(pool / name)
    for name in HELPERS:
        if not (source / name).exists():
            (pool / name).unlink(missing_ok=True)


def update(pool, backup, restore):
    with TemporaryDirectory(dir=pool, prefix=".reviewer-registration-stage.") as tmp:
        work = Path(tmp)
        stage = work / "source"
        stage.mkdir()
        if restore is None:
            save(pool, stage)
            env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
            env["GIT_CEILING_DIRECTORIES"] = str(work)
            subprocess.run(
                ["git", "apply", str(DEPLOY / "reviewer-registration.patch")],
                cwd=stage, env=env, check=True,
            )
            for name in HELPERS:
                path = stage / name
                shutil.copyfile(PACKAGE / path.name, path)
                path.chmod(0o600)
        else:
            save(restore, stage)
            # A later observer upgrade can have its own backup. Restore that
            # upgrade first so this operation does not overwrite its changes.
        for name in PATHS:
            path = stage / name
            if path.exists():
                compile(path.read_bytes(), str(path), "exec")
        backup.mkdir(mode=0o700)
        save(pool, backup)
        staging = work / "publish"
        staging.mkdir()
        try:
            publish(stage, pool, staging)
        except OSError:
            publish(backup, pool, staging)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pool", type=Path)
    parser.add_argument("backup", type=Path, help="new directory for current sources")
    parser.add_argument("--restore", type=Path, help="directory with saved sources")
    args = parser.parse_args()
    update(args.pool.resolve(), args.backup.resolve(), args.restore)


if __name__ == "__main__":
    main()
