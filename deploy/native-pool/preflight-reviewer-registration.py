"""Check the install and rollback with private copies of pool sources."""
import argparse
from pathlib import Path
import os
import runpy
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

DEPLOY = Path(__file__).resolve().parent
QA = DEPLOY.parents[1] / "qa"
REVIEW = (
    "implementation.py", "restart-role.py", "native_claim_review.py",
    "phased_evidence.py", "project_routing.py", "review_artifact.py",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pool", type=Path)
    parser.add_argument("--observer-patch", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="native-pool-registration-") as directory:
        root = Path(directory)
        stage = root / "pool"
        (stage / "review").mkdir(parents=True)
        (stage / "monitor").mkdir()
        for name in REVIEW:
            shutil.copy2(args.pool / "review" / name, stage / "review" / name)
        shutil.copy2(args.pool / "monitor/observe.py", stage / "monitor/observe.py")
        if args.observer_patch:
            observer = stage / "monitor"
            shutil.copy2(args.pool / "monitor/sentry.py", observer / "sentry.py")
            subprocess.run(["git", "apply", str(args.observer_patch.resolve())],
                           cwd=observer, check=True)
        original = root / "before-113"
        shutil.copytree(stage / "review", original)
        subprocess.run(["git", "apply", "--reverse", str(DEPLOY / "review-artifact.patch")],
                       cwd=original, check=True)
        baseline = {path.relative_to(stage): path.read_bytes()
                    for path in stage.rglob("*.py")}
        update = runpy.run_path(str(DEPLOY / "install-reviewer-registration.py"))["update"]

        def install(backup, restore=None):
            # This private source copy has no observer or supervisor.
            update(stage, backup, restore, lambda: None, lambda: None)

        previous = root / "before-registration"
        install(previous)
        env = dict(os.environ, NATIVE_POOL_REGISTRATION_FIXTURE=str(stage),
                   NATIVE_POOL_IMPLEMENTATION=str(stage / "review/implementation.py"),
                   NATIVE_POOL_ORIGINAL_IMPLEMENTATION=str(original / "implementation.py"))
        for test in ("test_native_pool_reviewer_registration.py", "test_native_pool_review_artifact.py",
                     "test_native_pool_reviewer_restart.py"):
            subprocess.run([sys.executable, "-B", str(QA / test)], env=env, check=True)
        install(root / "installed", previous)
        restored = {path.relative_to(stage): path.read_bytes()
                    for path in stage.rglob("*.py")}
        if restored != baseline:
            raise RuntimeError("registration rollback did not restore the installed sources")
        install(root / "reinstalled-backup")
        upgraded = root / "installed"
        for path in upgraded.rglob("*.py"):
            if (stage / path.relative_to(upgraded)).read_bytes() != path.read_bytes():
                raise RuntimeError(f"reinstall did not reproduce {path.relative_to(upgraded)}")
        print("Install, rollback, and reinstall verified.")


if __name__ == "__main__":
    main()
