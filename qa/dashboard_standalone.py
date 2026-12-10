"""Check the standalone dashboard against a completed two-ticket Dev receipt."""

import argparse
import json
import os
from pathlib import Path
import re
import select
import shlex
import shutil
import signal
import subprocess
import tempfile

from dashboard_live_qualification import require
from dev_command_history import kill_group


DEV = ("https://tix.dev.epiphytic.org", "tixology")
DRIVER = Path(__file__).with_name("dashboard_browser.mjs").resolve()
TICKET = re.compile(r"[a-z0-9][a-z0-9-]{0,95}")


def completed_cases(receipt):
    """Read the public receipt in server order and retain only projected fields."""
    require(tuple(receipt["target"]) == DEV, "expected a Dev qualification receipt")
    tickets = receipt["created"]
    require(len(tickets) == 2 and len(set(tickets)) == 2 and all(TICKET.fullmatch(t) for t in tickets),
            "expected two distinct fixture tickets")
    parent = receipt["parent"]
    require(parent.startswith("/task/") and parent.endswith("/") and parent != "/task/",
            "expected a dedicated task subtree")
    require(set(receipt["disposition"]) == set(tickets), "fixture disposition is incomplete")
    grants = receipt["grants"]
    retired = receipt["retired"]
    require(grants and set(grants) == set(retired) and all(
        grant.get("revocation") == retired[key] and retired[key].get("id") == key
        and type(retired[key].get("revoked_at")) is int and retired[key]["revoked_at"] > 0
        for key, grant in grants.items()
    ), "fixture grant retirement is incomplete")
    require([worker["ticket"] for worker in receipt["worker"]] == tickets,
            "worker evidence does not match the fixture order")

    cases = []
    for ticket, sibling, worker in zip(tickets, reversed(tickets), receipt["worker"]):
        path = parent + ticket + "/"
        require(receipt["disposition"][ticket] == {"id": ticket, "path": path, "status": "completed"},
                "expected a completed fixture at the recorded path")
        entries = []
        for record in worker["records"]:
            command, code, completed = (record[name] for name in ("command", "exit_code", "completed_at_ms"))
            require(command in ("git [redacted]", "[redacted]") and type(code) is int and code >= 0
                    and type(completed) is int and completed > 0,
                    "expected a redacted command, exit code, and completion time")
            entries.append([command, code, completed])
        require(0 < len(entries) <= 20 and all(a[2] > b[2] for a, b in zip(entries, entries[1:])),
                "expected one complete page of commands in descending completion order")
        cases.append(dict(ticket=ticket, sibling=sibling, path=path, entries=entries))
    return cases


def check_browser(cli, identity, case, *, cwd, env, target):
    """Start the real dashboard and pass its launch URL to Chrome over private IPC."""
    node = shutil.which("node", path=env["PATH"])
    require(node is not None, "Node 22 or later is required")
    with tempfile.TemporaryDirectory(prefix="tix-standalone-", dir=env.get("TMPDIR")) as directory:
        scratch = Path(directory)
        pipe = scratch / "launch"
        os.mkfifo(pipe, mode=0o600)
        for launcher in ("open", "xdg-open"):
            opener = scratch / launcher
            opener.write_text(f'''#!/bin/sh
[ "$#" -eq 1 ] || exit 2
printf '%s\\n' "$1" > {shlex.quote(str(pipe))}
''')
            opener.chmod(0o700)
        browser_env = {key: env[key] for key in ("PATH", "A5_CHROME") if key in env}
        browser_env.update(HOME=directory, TMPDIR=directory)
        dashboard_env = dict(env, PATH=directory)
        with os.fdopen(os.open(pipe, os.O_RDWR | os.O_NONBLOCK), "rb") as receiver:
            with subprocess.Popen(
                [cli, "--origin", target[0], "--project", target[1],
                 "dashboard", case["ticket"], "--viewer-identity", identity],
                cwd=cwd, env=dashboard_env, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            ) as dashboard:
                try:
                    if not select.select([receiver], [], [], 10)[0]:
                        raise RuntimeError("Dashboard did not hand off its launch URL.")
                    launch = receiver.read(1024).decode("ascii").strip()
                    require(re.fullmatch(r"http://127\.0\.0\.1:[0-9]+/[a-f0-9]{64}/launch\?key=[a-f0-9]{64}", launch),
                            "Dashboard did not provide a loopback launch URL.")
                    with subprocess.Popen(
                        [node, DRIVER], env=browser_env, cwd=cwd, text=True, start_new_session=True,
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    ) as browser:
                        try:
                            summary, _ = browser.communicate(
                                json.dumps(dict(standalone=case, launch=launch)), timeout=90,
                            )
                        except BaseException:
                            kill_group(browser, signal.SIGKILL)
                            browser.wait()
                            raise
                        if browser.returncode:
                            raise RuntimeError("Standalone Chrome projection check failed.")
                        return json.loads(summary)
                finally:
                    dashboard.terminate()
                    try:
                        dashboard.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        dashboard.kill()
                        dashboard.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", required=True, type=Path)
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--viewer-identity", type=Path)
    args = parser.parse_args()
    if (args.cli is None) != (args.viewer_identity is None):
        parser.error("--cli and --viewer-identity must be supplied together")
    try:
        cases = completed_cases(json.loads(args.receipt.read_text()))
        if args.cli is None:
            print(json.dumps({"tickets": len(cases), "commands": [len(case["entries"]) for case in cases]}))
            return
        cli = args.cli.resolve(strict=True)
        identity = args.viewer_identity.resolve(strict=True)
        env = {key: os.environ[key] for key in (
            "PATH", "HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME",
            "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "TIXOLOGY_KEYCHAIN",
            "TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE", "A5_CHROME",
        ) if key in os.environ}
        # A disposable working directory avoids selecting a repository signer.
        with tempfile.TemporaryDirectory(prefix="tix-standalone-cwd-", dir=env.get("TMPDIR")) as cwd:
            for case in cases:
                print(json.dumps(check_browser(cli, identity, case, cwd=cwd, env=env, target=DEV)))
    except RuntimeError as error:
        parser.exit(1, f"{error}\n")
    except (KeyError, TypeError, ValueError, OSError, subprocess.TimeoutExpired):
        parser.exit(1, "Standalone dashboard qualification failed.\n")


if __name__ == "__main__":
    main()
