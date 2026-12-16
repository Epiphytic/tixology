"""Run the shipped skill commands over a private test channel on loopback hosts."""

import argparse
from functools import partial
import json
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from urllib.parse import parse_qsl, urlsplit

from run import ROOT, native, worker
from signing import OPERATOR
from workflow_rework_profile import signed

PROJECT = "invite-test"
SCOPE = "/task/example/"
SKILL = ROOT / "integrations/agent-turn/skills/dashboard-invite/SKILL.md"


def guided_issue():
    # The agent sees only the public skill and a synthetic request. The parent
    # accepts exactly one allowlisted argv vector, never shell text.
    prompt = SKILL.read_text() + """
Synthetic user request: Send me one dashboard invitation for the confirmed
project invite-test and /task/example/ at the approved origin. The private
delivery action and delegated issuer are available. Return only a JSON
array of strings for the command the private action should execute.
Do not run tools or commands yourself."""
    with TemporaryDirectory(prefix="invite-guidance-") as cwd:
        trial = subprocess.run(["codex", "exec", "--ephemeral", "--ignore-user-config",
                                "--ignore-rules", "--skip-git-repo-check", "--sandbox", "read-only",
                                "--model", "gpt-6.2-sol", "-"], cwd=cwd, input=prompt,
                               timeout=75, capture_output=True, text=True, check=True)
        args = json.loads(trial.stdout)
    if args != ["tix", "--project", PROJECT, "dashboard-invite", "issue",
                "--scope", SCOPE, "--delivery", "chat"]:
        raise ValueError("agent did not select the approved private action")
    return args[1:]


def exercise(host, state, cli, signer, guided=None):
    commands = {}
    for line in SKILL.read_text().splitlines():
        if line.startswith("tix --project PROJECT dashboard-invite "):
            args = shlex.split(line)
            commands[args[4]] = args[1:]
    assert set(commands) == {"issue", "cancel", "reissue"}
    if guided is not None:
        commands["issue"] = guided
    with host(state / "db") as origin:
        assert urlsplit(origin).hostname == "127.0.0.1"

        def send(path, body, actor=1, expect=200):
            return signed(origin, signer, "POST", f"/projects/{PROJECT}" + path, body,
                          actor=actor, expect=expect)

        send("/bootstrap", {"recipient": OPERATOR}, expect=201)
        send("/nodes", {"id": "example", "path": SCOPE, "title": "Example"}, expect=201)

        def run(action, previous=None, actor=1, denied=False):
            home = state / "home"
            home.mkdir(exist_ok=True)
            env = {"HOME": str(home), "PATH": os.environ["PATH"], "XDG_CONFIG_HOME": str(home),
                   "TIXOLOGY_ORIGIN": origin}
            if actor:
                env["TIXOLOGY_SECRET_KEY"] = f"{actor:064x}"
            args = [{"PROJECT": PROJECT, "ID": previous}.get(arg, arg) for arg in commands[action]]
            # Supply the dedicated channel only to the child. No parent descriptor mutation.
            reader, writer = socket.socketpair()
            with reader:
                with writer:
                    launch = ("import os,sys; fd=int(sys.argv[1]); os.dup2(fd,3); "
                              "os.set_inheritable(3,True); os.execv(sys.argv[2],sys.argv[2:])")
                    proc = subprocess.run([sys.executable, "-I", "-c", launch, str(writer.fileno()), cli, *args],
                                          cwd=home, env=env, pass_fds=(writer.fileno(),),
                                          stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
                reader.settimeout(3)
                message = reader.makefile("rb").read(8192).decode()
            output = proc.stdout + proc.stderr
            assert b"secret" not in output and b"/dashboard/#" not in output
            if denied:
                assert proc.returncode and not message
                return
            assert proc.returncode == 0, (action, proc.returncode)
            receipt = json.loads(proc.stdout)
            if action == "cancel":
                assert receipt["cancelled"] and not message
                return
            assert message.count("](") == 1 and SCOPE in message
            assert all(word in message.lower() for word in ("single-use", "expires", "replacement", "fingerprint"))
            link = re.search(r"\]\(([^)]+)\)", message)[1]
            base, fragment = link.split("#")
            assert base == origin + "/dashboard/"
            values = dict(parse_qsl(fragment, strict_parsing=True))
            assert values.pop("origin") == origin and values.pop("project") == PROJECT
            assert values["invitation_id"] == receipt["invitation_id"] != previous
            code = values["secret"].encode()
            assert len(code) == 64 and code not in output
            assert all(code not in p.read_bytes() for p in home.rglob("*") if p.is_file())
            return values

        route = "/dashboard/invitations/"
        run("issue", actor=0, denied=True)
        run("issue", actor=3, denied=True)
        first = run("issue")
        for _ in range(2):
            assert send(route + "preview", first, actor=2)["scope"] == SCOPE
        second = run("reissue", first["invitation_id"])
        send(route + "preview", first, actor=2, expect=403)
        run("cancel", second["invitation_id"])
        send(route + "pair", second, actor=2, expect=403)
        final = run("issue")
        pair = send(route + "pair", final, actor=2)
        send(route + "pair", final, actor=3, expect=403)
        approval = {k: pair[k] for k in ("invitation_id", "browser_key")}
        send(route + "approve", approval)
        send(route + "preview", final, actor=2, expect=403)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("cli", "signer", "native", "worker-config"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--fresh-agent", action="store_true", help="Run an opt-in synthetic Sol trial")
    args = parser.parse_args()
    guided = guided_issue() if args.fresh_agent else None
    for name, host in (("sqlite", partial(native, executable=args.native.resolve())),
                       ("workerd", partial(worker, config=args.worker_config.resolve()))):
        with TemporaryDirectory(prefix="dashboard-invite-") as directory:
            exercise(host, Path(directory), args.cli.resolve(), args.signer.resolve(), guided)
        print(name, "private skill delivery passed")
