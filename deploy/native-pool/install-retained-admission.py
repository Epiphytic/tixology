"""Install or restore retained admission sources while the three roles are stopped."""
import argparse
from contextlib import ExitStack
import fcntl
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

DEPLOY = Path(__file__).resolve().parent
PACKAGE = DEPLOY.parents[1] / "integrations/native-pool"
SCRIPTS = ("review/implementation.py", "review/operations.py", "review/project-routing-listener.py")
HELPERS = ("review/retained_admission.py",)
ROUTER_BASELINES = {
    "1b1157cad194cfe76b102affdf5b77ae5cfdd22a4c6ac115546f4a377862b0e7",
    "22d5d147135e8b85eb955eb9f9618b50ec98cab0b54e61365969bf0a7dba46fc",
    "3b9557ae042d1fcf9b901c909e0fc8193aa7c99b079d0001d1979149780f94f8",
    "2b49a38f2285de104a801408752928006daaf341ea7e9445a4c27eb224d2b2fe",
}
PATHS = (*HELPERS, *SCRIPTS)
LOCKS = ("review/project-routing/routing-lock", "review/implementation/listener.lock",
         "review/implementation/restart.lock", "review/operations/lock")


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
    artifact = pool / "review/review_artifact.py"
    if (artifact.is_symlink() or not artifact.is_file()
            or artifact.read_bytes() != (PACKAGE / artifact.name).read_bytes()):
        raise ValueError("install the reviewed exact artifact helper first")
    with ExitStack() as locks:
        for name in LOCKS:
            path = pool / name
            if path.parent.is_dir():
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
                lock = locks.enter_context(os.fdopen(fd, "a"))
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as error:
                    raise RuntimeError(f"stop the role that holds {name}") from error
        update_stopped(pool, backup, restore)


def update_stopped(pool, backup, restore):
    with TemporaryDirectory(dir=pool, prefix=".retained-admission-stage.") as tmp:
        work = Path(tmp)
        stage = work / "source"
        stage.mkdir()
        if restore is None:
            save(pool, stage)
            router = stage / SCRIPTS[2]
            digest = hashlib.sha256(router.read_bytes()).hexdigest()
            if (stage / HELPERS[0]).exists() or digest not in ROUTER_BASELINES:
                raise ValueError("expected the reviewed routing baseline")
            env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
            env["GIT_CEILING_DIRECTORIES"] = str(work)
            subprocess.run(
                ["git", "apply", str(DEPLOY / "retained-admission.patch")],
                cwd=stage, env=env, check=True,
            )
            shutil.copyfile(PACKAGE / router.name, router)
            for name in HELPERS:
                path = stage / name
                shutil.copyfile(PACKAGE / path.name, path)
                path.chmod(0o600)
        else:
            save(restore, stage)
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
