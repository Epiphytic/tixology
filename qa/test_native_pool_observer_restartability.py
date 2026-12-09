"""Check the installer stop gate against disposable signed services."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import select
import signal
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

from run import native, worker

SCRIPT = Path(__file__).resolve()
INSTALLER = SCRIPT.parents[1] / "deploy/native-pool/install-reviewer-registration.py"
TASK = "native-build-pool"
SCOPE = f"/task/{TASK}/"
PROJECT = "observer-restart-fixture"
FIXTURE_START = f"{os.getuid()} Wed Dec  9 12:00:00 2026"


def fixture_tix(args):
    """Replace the native credential store and broker with a file and child environment."""
    cli, origin, project, pointer = args[0], args[2], args[4], Path(args[6])
    assert args[1:7] == ["--origin", origin, "--project", PROJECT, "--identity-file", str(pointer)]
    assert origin.startswith("http://127.0.0.1:")
    assert pointer.name == "identity.json"
    if args[7:11] == ["session", "run", "--no-prompt", "--"]:
        assert not any(name.startswith("TIXOLOGY_") for name in os.environ)
        try:
            credential = pointer.with_name("credential").read_text()
        except FileNotFoundError:
            sys.exit("fixture native credential is unavailable")
        os.execvpe(args[11], args[11:], {**os.environ, "FIXTURE_OBSERVER_SIGNER": credential})
    assert args[7:] in (["pubkey"], ["read", TASK])
    os.execve(cli, [cli, "--origin", origin, "--project", project, *args[7:]], {
        **os.environ, "TIXOLOGY_SECRET_KEY": os.environ["FIXTURE_OBSERVER_SIGNER"],
        # Keep automatic CLI collection away from the modeled native inventory.
        "XDG_STATE_HOME": str(Path(os.environ["XDG_STATE_HOME"]) / "signed-cli"),
    })


def keeper(probe):
    print("started", flush=True)
    for line in sys.stdin:
        assert line.strip() == "read"
        result = subprocess.check_output([*probe, "read", TASK], text=True)
        print(json.dumps(json.loads(result)), flush=True)


def grants(server):
    rows = []
    for path in server.rglob("*.sqlite*"):
        if path.suffix not in {".sqlite", ".sqlite3"}:
            continue
        with sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True) as db:
            if db.execute("SELECT 1 FROM sqlite_schema WHERE name = 'grants'").fetchone():
                rows.extend(db.execute("SELECT * FROM grants ORDER BY id"))
    assert any(row[0] == "observer" for row in rows)
    return rows


def exercise(origin, root, cli):
    env = {name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")}
    env.update(XDG_CONFIG_HOME=str(root / "config"), XDG_STATE_HOME=str(root / "state"))

    def call(actor, *args, body=None, check=True):
        return subprocess.run(
            [cli, "--origin", origin, "--project", PROJECT, *args],
            input=json.dumps(body) if body is not None else None, cwd=root, text=True,
            env={**env, "TIXOLOGY_SECRET_KEY": f"{actor:064x}",
                 "XDG_STATE_HOME": str(root / "state/signed-cli")},
            check=check, capture_output=True,
        )

    operator, observer, ungranted = (call(actor, "pubkey").stdout.strip() for actor in (1, 2, 3))
    call(1, "request", "POST", "/bootstrap", "--json", "-", body={"recipient": operator})
    for task, path in ((TASK, SCOPE), ("outside", "/task/outside/")):
        call(1, "request", "POST", "/nodes", "--json", "-", body={
            "id": task, "path": path, "title": task,
        })
    call(1, "request", "POST", "/grants", "--json", "-", body={
        "id": "observer", "parent_id": "root-task", "recipient": observer,
        "branch": SCOPE, "actions": ["read", "suggest"], "delegable": False,
    })
    assert call(2, "read", "outside", check=False).returncode != 0
    original_grants = grants(root / "server")

    pool = root / "pool"
    (pool / "review").mkdir(parents=True)
    monitor = pool / "monitor"
    monitor.mkdir()
    pointer = monitor / "identity.json"
    pointer.write_text(json.dumps({"profile": "fixture", "public_key": observer}))
    credential = monitor / "credential"
    credential.write_text(f"{2:064x}")

    installer = runpy.run_path(str(INSTALLER))["main"]
    scripts = installer.__globals__["SCRIPTS"]
    before = {name: b"version = 1\n" for name in scripts}
    for name, contents in before.items():
        (pool / name).write_bytes(contents)
    (root / "reviewer-registration.patch").write_text(
        "--- a/monitor/observe.py\n+++ b/monitor/observe.py\n"
        "@@ -1 +1 @@\n-version = 1\n+version = 2\n"
    )
    installer.__globals__["DEPLOY"] = root

    tix = (sys.executable, str(SCRIPT), "--fixture-tix", str(cli))
    selection = ("--origin", origin, "--project", PROJECT, "--identity-file", str(pointer))
    probe = (*tix, *selection)
    pause_log = root / "pause"
    backup = root / "backup"
    rollback = root / "rollback"
    with subprocess.Popen(
        [*probe, "session", "run", "--no-prompt", "--", sys.executable, str(SCRIPT), "--keeper", *probe],
        cwd=root, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as live:
        try:
            def live_line():
                assert select.select([live.stdout], [], [], 10)[0], "observer fixture read timed out"
                return live.stdout.readline()

            assert live_line().strip() == "started"

            def existing_read():
                live.stdin.write("read\n")
                live.stdin.flush()
                result = json.loads(live_line())
                assert result["id"] == TASK and result["path"] == SCOPE

            def run_install(destination, *options, pause_pid=live.pid, expected=observer,
                            collect=None):
                pause = [
                    sys.executable, str(SCRIPT), "--pause", str(pause_log), str(pause_pid),
                ]
                if collect is not None:
                    inventory, profile, holder = collect
                    pause.extend([str(inventory), profile, str(holder), str(credential)])
                argv = [str(INSTALLER), str(pool), str(destination), *options,
                        "--observer-public-key", expected, "--pause-command", *pause]
                with patch.object(sys, "argv", argv), patch.dict(
                    os.environ, {**env, "TIXOLOGY_SESSION_SOCKET": "/fixture/old-broker",
                                 "TIXOLOGY_SESSION_CAPABILITY": "old-broker",
                                 "TIXOLOGY_SESSION_INVENTORY": "/fixture/old-inventory",
                                 "TIXOLOGY_ORIGIN": "https://incorrect.invalid",
                                 "TIXOLOGY_PROJECT": "incorrect",
                                 "TIXOLOGY_PROFILE": "incorrect",
                                 "TIXOLOGY_TURN_BINDING": "/fixture/other-binding"}, clear=True,
                ), patch.dict(installer.__globals__, {
                    "OBSERVER_TIX": tix, "OBSERVER_TARGET": (origin, PROJECT),
                    "process_start": lambda pid, **_: FIXTURE_START,
                }):
                    installer()

            existing_read()
            credential.unlink()
            # The existing process can still make a signed read without its stored key.
            existing_read()
            for saved, expected in ((None, observer), (f"{3:064x}", observer),
                                    (f"{3:064x}", ungranted)):
                if saved is not None:
                    credential.write_text(saved)
                pointer.write_text(json.dumps({"profile": "fixture", "public_key": expected}))
                try:
                    run_install(backup, expected=expected)
                except SystemExit as error:
                    assert "observer signing preflight failed" in str(error), str(error)
                else:
                    raise AssertionError("installer accepted an unavailable observer signer")
                assert live.poll() is None
                assert not pause_log.exists() and not backup.exists()
                assert {name: (pool / name).read_bytes() for name in scripts} == before
                existing_read()
                assert call(2, "read", "outside", check=False).returncode != 0
                assert grants(root / "server") == original_grants

            credential.write_text(f"{2:064x}")
            pointer.write_text(json.dumps({"profile": "agent-" + "1" * 26, "public_key": observer}))
            for options in ((), ("--restore", str(pool))):
                try:
                    run_install(backup, *options)
                except SystemExit as error:
                    assert "managed observer profile" in str(error), str(error)
                else:
                    raise AssertionError("installer accepted a managed observer profile")
                assert live.poll() is None
                assert not pause_log.exists() and not backup.exists()
                assert {name: (pool / name).read_bytes() for name in scripts} == before
                existing_read()
                assert grants(root / "server") == original_grants

            owner = {"public_key": observer, "origin": origin, "project": PROJECT, "created": 0}
            namespace = hashlib.sha256(b"").hexdigest()
            inventory = Path(env["XDG_STATE_HOME"]) / "tixology/credentials" / f"{namespace}.json"
            inventory.parent.mkdir(parents=True, exist_ok=True)
            (monitor / "observer.pid").write_text(str(live.pid))
            profile = json.loads(pointer.read_text())["profile"]
            with subprocess.Popen(["/bin/cat"], stdin=subprocess.PIPE, start_new_session=True) as holder:
                try:
                    holder_option = ("--observer-keeper", str(holder.pid))
                    valid = {**owner, "processes": {str(holder.pid): FIXTURE_START}}
                    for bad in ({**valid, "public_key": ungranted},
                                {**valid, "origin": "http://127.0.0.1:1"},
                                {**valid, "project": "wrong-project"},
                                {**valid, "processes": {}},
                                {**valid, "processes": {str(holder.pid): FIXTURE_START.replace("  ", " ")}}):
                        inventory.write_text(json.dumps({"workers": {profile: bad}, "leases": {}}))
                        try:
                            run_install(backup, *holder_option)
                        except SystemExit as error:
                            assert "verified independent keeper custody" in str(error)
                        else:
                            raise AssertionError("installer accepted an incorrect keeper attachment")
                        assert live.poll() is None
                        assert not pause_log.exists() and not backup.exists()
                        existing_read()
                        assert grants(root / "server") == original_grants
                    inventory.write_text(json.dumps({"workers": {profile: valid}, "leases": {}}))
                    inventory.chmod(0o600)
                    before_inventory = inventory.read_bytes()
                    (monitor / "observer.pid").write_text(str(holder.pid))
                    try:
                        run_install(backup, *holder_option)
                    except SystemExit as error:
                        assert "verified independent keeper custody" in str(error)
                    else:
                        raise AssertionError("installer accepted the observer as its own keeper")
                    assert not pause_log.exists() and not backup.exists()
                    assert live.poll() is None
                    (monitor / "observer.pid").write_text(str(live.pid))
                    run_install(backup, *holder_option, collect=(inventory, profile, holder.pid))
                    assert holder.poll() is None
                    with patch.dict(os.environ, env, clear=True):
                        again = subprocess.check_output([*probe, "session", "run", "--no-prompt",
                                                         "--", *probe, "read", TASK], text=True)
                    assert json.loads(again)["path"] == SCOPE
                    assert inventory.read_bytes() == before_inventory
                    assert grants(root / "server") == original_grants
                finally:
                    holder.terminate()
            assert live.wait(timeout=10) == -signal.SIGTERM
            assert pause_log.read_text() == "paused\n"
            assert (monitor / "observe.py").read_bytes() == b"version = 2\n"

            pause_log.unlink()
            pointer.write_text(json.dumps({"profile": "fixture", "public_key": observer}))
            credential.unlink()
            try:
                run_install(rollback, "--restore", str(backup), pause_pid=0)
            except SystemExit as error:
                assert "observer signing preflight failed" in str(error), str(error)
            else:
                raise AssertionError("rollback accepted an unavailable observer signer")
            assert not pause_log.exists() and not rollback.exists()
            assert (monitor / "observe.py").read_bytes() == b"version = 2\n"
            assert grants(root / "server") == original_grants

            credential.write_text(f"{2:064x}")
            run_install(rollback, "--restore", str(backup), pause_pid=0)
            assert {name: (pool / name).read_bytes() for name in scripts} == before
            run_install(root / "reinstall", pause_pid=0)
            assert (monitor / "observe.py").read_bytes() == b"version = 2\n"
        finally:
            if live.poll() is None:
                live.terminate()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--native-executable", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="observer-restart-") as directory:
        root = Path(directory).resolve()
        host = (native(root / "server", executable=args.native_executable)
                if args.host == "native" else worker(root / "server"))
        with patch.dict(os.environ, {
            "CLOUDFLARE_DEV_REGISTRY_PATH": str(root / "registry"),
            "CLOUDFLARE_CF_FETCH_ENABLED": "false",
            "WRANGLER_LOG_PATH": str(root / "wrangler.log"),
        }), host as origin:
            exercise(origin, root, args.cli.resolve())
    print(f"Observer signer restartability passed on {args.host}.")


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--fixture-tix", *args]:
            fixture_tix(args)
        case ["--keeper", *probe]:
            keeper(probe)
        case ["--pause", log, pid, *managed]:
            if int(pid):
                os.kill(int(pid), signal.SIGTERM)
            if managed:
                inventory, profile, holder, credential = managed
                worker = json.loads(Path(inventory).read_text())["workers"][profile]
                # Model the collector after the observer's attachment has stopped.
                try:
                    survives = (holder != pid and os.getsid(int(holder)) == int(holder)
                                and worker["processes"].get(holder) == FIXTURE_START)
                except ProcessLookupError:
                    survives = False
                if not survives:
                    Path(credential).unlink()
            with Path(log).open("a") as output:
                output.write("paused\n")
        case _:
            main()
