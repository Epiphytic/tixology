"""Run the exact macOS native file watcher test five times on the checkout volume."""
import os
from pathlib import Path
import platform
import signal
import subprocess
import tempfile
import time


CHECKOUT = Path(__file__).resolve().parents[1]
CARGO_TEST = (
    "cargo", "test", "--locked", "--manifest-path", "crates/cli/Cargo.toml",
    "--test", "activity_watch_files",
)
TEST = "reports_native_changes_after_registration_and_flushes"
TRIALS = 5


def run(args, env, timeout):
    with subprocess.Popen(args, cwd=CHECKOUT, env=env, stdin=subprocess.DEVNULL,
                          start_new_session=True) as child:
        try:
            return child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            print(f"Process deadline exceeded ({timeout} s).", flush=True)
            return 124
        finally:
            # The test can exit before its watcher finishes. Reap its process group.
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def qualify(anchor):
    with tempfile.TemporaryDirectory(prefix="macos-file-events-", dir=anchor) as scratch:
        root = Path(scratch).resolve(strict=True)
        if root.stat().st_dev != CHECKOUT.stat().st_dev:
            raise ValueError("watcher fixtures must use the checkout volume")
        env = os.environ.copy()
        env.setdefault("CARGO_TARGET_DIR", str(root / "build"))
        env.setdefault("CARGO_PROFILE_TEST_DEBUG", "0")
        env.setdefault("CARGO_PROFILE_DEV_DEBUG", "0")
        env["TMPDIR"] = str(root)
        build = run([*CARGO_TEST, "--no-run"], env, 720)
        if build:
            return build

        failures = 0
        for trial in range(1, TRIALS + 1):
            started = time.monotonic()
            with tempfile.TemporaryDirectory(prefix="trial-", dir=root) as fixture:
                status = run([*CARGO_TEST, TEST, "--", "--exact", "--nocapture"],
                             dict(env, TMPDIR=fixture), 20)
            failures += int(status != 0)
            print(f"Trial {trial}/{TRIALS} finished with status {status} "
                  f"in {time.monotonic() - started:.2f} s.", flush=True)
        print(f"{TRIALS - failures}/{TRIALS} native watcher trials passed.", flush=True)
        return int(failures > 0)


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


def main():
    if platform.system() != "Darwin":
        raise SystemExit("macOS is required for the FSEvents qualification")
    anchor = CHECKOUT / "target"
    try:
        anchor.mkdir()
        created = True
    except FileExistsError:
        created = False
    try:
        if anchor.is_symlink() or not anchor.is_dir():
            raise ValueError("the checkout target must be a real directory")
        return qualify(anchor)
    finally:
        if created:
            try:
                anchor.rmdir()
            except OSError:
                # Concurrent builds can legitimately use target.
                pass


if __name__ == "__main__":
    signal.signal(signal.SIGHUP, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    raise SystemExit(main())
