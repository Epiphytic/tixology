"""Check observer restartability before pausing roles and replacing their sources."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import signal
import subprocess
from tempfile import TemporaryDirectory

DEPLOY = Path(__file__).resolve().parent
PACKAGE = DEPLOY.parents[1] / "integrations/native-pool"
SCRIPTS = ("review/implementation.py", "review/restart-role.py", "monitor/observe.py")
HELPERS = ("review/reviewer_registration.py", "review/slot_capacity.py")
PATHS = (*HELPERS, *SCRIPTS)
OBSERVER_TIX = (Path.home() / ".local/bin/tix",)
OBSERVER_TARGET = ("https://tix.dev.epiphytic.org", "tixology")
OBSERVER_TASK = "native-build-pool"
process_start = runpy.run_path(str(PACKAGE / "slot_capacity.py"))["process_start"]


def observer_custody(monitor, identity, keeper, env, *, before_pause, expected_stamp=None):
    """Check an existing keeper attachment without modifying the inventory."""
    try:
        if type(keeper) is not int or not 1 < keeper <= 2**31 - 1:
            raise ValueError
        stamp = process_start(keeper, inventory_stamp=True)
        if (not stamp or stamp.split()[0] != str(os.getuid())
                or (expected_stamp is not None and stamp != expected_stamp)
                or os.getsid(0) == keeper
                or os.getsid(keeper) != keeper or os.getpgid(keeper) != keeper):
            raise ValueError
        if before_pause:
            observer = int((monitor / "observer.pid").read_text())
            if not 1 < observer <= 2**31 - 1 or os.getsid(observer) == keeper:
                raise ValueError
            reviewer = monitor.parent / "review/implementation/listener.json"
            if reviewer.exists():
                record = json.loads(reviewer.read_bytes())
                reviewer_pid = record.get("session", record)["pid"]
                if type(reviewer_pid) is not int or not 1 < reviewer_pid <= 2**31 - 1:
                    raise ValueError
                try:
                    if os.getsid(reviewer_pid) == keeper:
                        raise ValueError
                except ProcessLookupError:
                    pass
        states = [Path(env.get(name, "")) for name in ("XDG_STATE_HOME", "XDG_CONFIG_HOME")]
        states.append(Path(env.get("HOME", "")) / ".local/state")
        state = next(path for path in states if path.is_absolute())
        namespace = hashlib.sha256(b"").hexdigest()  # Default credential store, as in the signer probe.
        path = state / "tixology/credentials" / f"{namespace}.json"
        inventory = json.loads(path.read_bytes())
        worker = inventory["workers"][identity["profile"]]
        origin, project = OBSERVER_TARGET
        if ((worker["public_key"], worker["origin"], worker["project"])
                != (identity["public_key"], origin, project)
                or worker["processes"][str(keeper)] != stamp
                or json.loads((monitor / "identity.json").read_bytes()) != identity
                or process_start(keeper, inventory_stamp=True) != stamp):
            raise ValueError
        return stamp
    except (OSError, ValueError, TypeError, AttributeError, KeyError, StopIteration) as error:
        raise RuntimeError("observer signing preflight failed: managed observer profile "
                           "requires verified independent keeper custody") from error


def observer_preflight(monitor, expected_key, keeper=None):
    pointer = monitor / "identity.json"
    try:
        configured = json.loads(pointer.read_bytes())
    except (OSError, ValueError) as error:
        raise RuntimeError("observer signing preflight failed: unreadable role pointer") from error
    if not (re.fullmatch(r"[0-9a-f]{64}", expected_key) and isinstance(configured, dict)
            and configured.keys() == {"profile", "public_key"}
            and isinstance(configured["profile"], str) and configured["profile"]
            and configured.get("public_key") == expected_key):
        raise RuntimeError("observer signing preflight failed: role pointer differs from approved signer")
    # A managed profile can pass a fresh read while its observer is alive.
    # Credential collection can retire it after the pause stops its last attachment.
    if re.fullmatch(r"tree-[0-9a-fA-F]{24}", configured["profile"]):
        raise RuntimeError("observer signing preflight failed: managed observer profile "
                           "is a worktree profile")
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("TIXOLOGY_", "GIT_"))}
    if not re.fullmatch(r"agent-[0-9a-f]{26}", configured["profile"]):
        fresh_observer_read(monitor, pointer, expected_key, env)
        return None

    stamp = observer_custody(monitor, configured, keeper, env, before_pause=True)

    def check_custody(*, before_pause):
        observer_custody(monitor, configured, keeper, env, before_pause=before_pause,
                         expected_stamp=stamp)
        if not before_pause:
            fresh_observer_read(monitor, pointer, expected_key, env)
            observer_custody(monitor, configured, keeper, env, before_pause=False,
                             expected_stamp=stamp)

    fresh_observer_read(monitor, pointer, expected_key, env)
    return check_custody


def fresh_observer_read(monitor, pointer, expected_key, env):
    origin, project = OBSERVER_TARGET
    cli = [*OBSERVER_TIX, "--origin", origin, "--project", project, "--identity-file", pointer]
    # Use the same fresh, target-bound session for the public key check and signed read.
    verify = """
expected=$1
task=$2
shift 2
actual=$("$@" pubkey) || exit 78
[ "$actual" = "$expected" ] || exit 78
exec "$@" read "$task"
"""
    command = [*cli, "session", "run", "--no-prompt", "--",
               "/bin/sh", "-c", verify, "observer-read", expected_key, OBSERVER_TASK, *cli]
    try:
        with subprocess.Popen(
            command, cwd=monitor, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True,
        ) as process:
            try:
                output, _ = process.communicate(timeout=20)
            except BaseException:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
                raise
        if process.returncode:
            raise RuntimeError("observer signing preflight failed: fresh signed read did not succeed")
        node = json.loads(output)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        raise RuntimeError("observer signing preflight failed: fresh signed read unavailable") from error
    if (not isinstance(node, dict) or node.get("id") != OBSERVER_TASK
            or node.get("path") != f"/task/{OBSERVER_TASK}/" or node.get("tree") != "task"):
        raise RuntimeError("observer signing preflight failed: unexpected scoped read result")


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


def update(pool, backup, restore, preflight, pause):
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
        check_custody = preflight()
        backup.mkdir(mode=0o700)
        save(pool, backup)
        staging = work / "publish"
        staging.mkdir()
        if check_custody is not None:
            check_custody(before_pause=True)
        try:
            pause()
        except (OSError, subprocess.SubprocessError) as error:
            raise RuntimeError(f"role pause failed; roles may be stopped; backup at {backup}") from error
        if check_custody is not None:
            try:
                check_custody(before_pause=False)
            except RuntimeError as error:
                raise RuntimeError(f"{error}; roles are stopped; backup at {backup}") from error
        try:
            publish(stage, pool, staging)
        except (OSError, ValueError) as error:
            recovery = work / "recovery"
            try:
                recovery.mkdir()
                publish(backup, pool, recovery)
            except (OSError, ValueError) as restore_error:
                raise RuntimeError("source publication and recovery failed; roles are stopped; "
                                   f"recover sources from backup at {backup}") from restore_error
            raise RuntimeError("source publication failed; sources restored; roles are stopped; "
                               f"backup at {backup}") from error


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pool", type=Path)
    parser.add_argument("backup", type=Path, help="new directory for current sources")
    parser.add_argument("--restore", type=Path, help="directory with saved sources")
    parser.add_argument("--observer-public-key", required=True, help="approved observer public key")
    parser.add_argument("--observer-keeper", type=int, help="PID of the registered observer keeper")
    parser.add_argument("--pause-command", nargs=argparse.REMAINDER, required=True,
                        help="scoped supervisor command and arguments; specify this option last")
    args = parser.parse_args()
    if not args.pause_command or not Path(args.pause_command[0]).is_absolute():
        parser.error("provide an absolute scoped supervisor command")
    pool = args.pool.resolve(strict=True)
    with (pool / ".reviewer-registration.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            update(pool, args.backup.resolve(), args.restore,
                   lambda: observer_preflight(pool / "monitor", args.observer_public_key,
                                              args.observer_keeper),
                   lambda: subprocess.run(args.pause_command, cwd=pool, stdin=subprocess.DEVNULL,
                                          check=True))
        except RuntimeError as error:
            raise SystemExit(str(error)) from None


if __name__ == "__main__":
    main()
