"""Exercise ordinary agent-launch --loop with a real CLI, scoped signers and a disposable server.

Run from qa/ordinary-handoff.sh or inside a private Linux Secret Service. Only the model
process is scripted. Every claim, hook, heartbeat and status check uses the real service.
"""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import shlex
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time

from run import native, worker

PLUGIN = Path(__file__).resolve().parents[1] / "integrations/agent-turn"
ARTIFACT = "a" * 40


def interrupt_reply(args):
    """Lose the reply after the real server commits, then deny readback until restart."""
    cli = os.environ["REAL_HANDOFF_CLI"]
    marker = Path(os.environ["RELEASE_COMMITTED"])
    outage = Path(os.environ["READBACK_OFFLINE"])
    if (outage.exists() and args[:2] == ["request", "GET"]
            and "/detached-review/receipts/" in args[2]):
        return 3
    if args[:2] == ["turn-update", "--stdin"]:
        payload = sys.stdin.buffer.read()
        result = subprocess.run([cli, *args], input=payload, stdout=subprocess.PIPE)
        if (result.returncode == 0 and json.loads(payload).get("protocol") == "detached-review-v1"
                and outage.exists()):
            marker.write_text(result.stdout.decode())
            return 3
        sys.stdout.buffer.write(result.stdout)
        return result.returncode
    os.execv(cli, [cli, *args])


def fixture_host():
    binding = json.loads(Path(os.environ["TIXOLOGY_TURN_BINDING"]).read_text())
    ticket = binding["ticket"]
    prior_state = None
    if ticket == "second":
        prior_state = json.loads(subprocess.check_output(
            [os.environ["TIXOLOGY_TURN_BINARY"], "status", "first"], text=True))["status"]
    with Path(os.environ["OBSERVED_HOSTS"]).open("a") as events:
        print(json.dumps({"ticket": ticket, "generation": binding["generation"],
                          "pid": os.getpid(), "started": time.monotonic(),
                          "first_status": prior_state}), file=events)
    hook = [sys.executable, os.environ["TIXOLOGY_TURN_HOOK"]]
    if ticket == "first":
        if os.environ["OUTCOME"] == "competing-completion":
            signal_file = Path(os.environ["FORCE_COMPLETE"])
            deadline = time.monotonic() + 20
            while not signal_file.is_file():
                assert time.monotonic() < deadline, "competing completion did not arrive"
                time.sleep(0.05)
            return
        if os.environ["OUTCOME"] in {"direct", "direct-crash", "direct-stop", "direct-revised"}:
            cli = os.environ["TIXOLOGY_TURN_BINARY"]
            complete = [cli, "complete", ticket]
            if os.environ["OUTCOME"] == "direct-revised":
                revision = json.loads(subprocess.check_output(
                    [cli, "revise", ticket, "--revision", "1", "--json", "-"],
                    input=json.dumps({"title": "Revised by the bound worker"}), text=True,
                ))["revision"]
                complete += ["--revision", str(revision)]
            subprocess.run(complete, check=True)
            if os.environ["OUTCOME"] == "direct-crash":
                os.kill(os.getpid(), signal.SIGKILL)
            if os.environ["OUTCOME"] != "direct-stop":
                return
            stop = subprocess.run([*hook, "stop"], input=json.dumps({"hook_event_name": "Stop",
                                  "turn_id": "after-complete"}), text=True)
            assert stop.returncode == 1, "an informational Stop cannot write through a retired lease"
            return
        if os.environ["OUTCOME"] == "hold":
            subprocess.run([*hook, "prepare-hold-handoff", os.environ["NEXT_OWNER"],
                            "External qualification is pending"], check=True)
        else:
            subprocess.run([*hook, "review-ready", ARTIFACT,
                            "Candidate verified; independent review required"], check=True)
    else:
        subprocess.run([*hook, "prepare-completion", "Second tix verified"], check=True)
    subprocess.run([*hook, "stop"], input=json.dumps({"hook_event_name": "Stop",
                   "turn_id": "turn-" + binding["generation"]}), text=True, check=True)
    if os.environ["OUTCOME"] == "crash" and ticket == "first":
        os.kill(os.getpid(), signal.SIGKILL)


def exercise(url, cli, root, outcome):
    env = {k: v for k, v in os.environ.items() if not k.startswith("TIXOLOGY_")}
    env.update(TIXOLOGY_PROJECT="handoff-" + outcome, TIXOLOGY_ORIGIN=url,
               XDG_CONFIG_HOME=str(root / "config"), XDG_STATE_HOME=str(root / "state"))
    def call(*args, body=None):
        return subprocess.check_output([cli, "--profile", "fixture", *args],
            cwd=root, env=env, text=True, input=None if body is None else json.dumps(body)).strip()
    def read(*args):
        return json.loads(call(*args))
    call("bootstrap")
    for ticket, priority in (("first", 200), ("second", 100)):
        call("request", "POST", "/nodes", "--json", "-", body={
            "id": ticket, "path": f"/task/{ticket}/", "title": ticket, "priority": priority})
    grants = ["--grant", "claim:/task/", "--grant", "read:/task/"]
    if outcome == "direct-revised":
        grants += ["--grant", "write:/task/first/"]
    identity = read("subagent", "new", "--operation", "builder", "--nogrants", *grants)["identity"]
    observed = root / "hosts"
    pool = root / "pool"
    pool.mkdir(mode=0o700)
    host_env = dict(env, TIXOLOGY_PROFILE=identity["profile"], TIXOLOGY_TURN_BINARY=str(cli),
                    OUTCOME=outcome, OBSERVED_HOSTS=str(observed), NEXT_OWNER=call("pubkey"))
    launch = [sys.executable, PLUGIN / "scripts/agent-launch.py", "--loop", pool,
              "--max-tickets", "2", "--", sys.executable, Path(__file__).resolve(), "--fixture-host"]
    if outcome == "lost":
        shim = root / "interrupt-reply"
        shim.write_text("#!/bin/sh\nexec " + shlex.join([sys.executable, str(Path(__file__).resolve()),
                                                       "--interrupt-reply"]) + ' "$@"\n')
        shim.chmod(0o700)
        marker = root / "committed.json"
        offline = root / "readback-offline"
        offline.touch()
        launch = [cli, "session", "run", "--", "env", f"TIXOLOGY_TURN_BINARY={shim}",
                  *launch[:2], "--in-session", *launch[2:]]
        host_env.update(REAL_HANDOFF_CLI=str(cli),
                        RELEASE_COMMITTED=str(marker), READBACK_OFFLINE=str(offline))
        result = subprocess.run(launch, cwd=root, env=host_env, timeout=120)
        assert result.returncode and marker.exists(), "fixture did not lose a committed receipt"
        assert read("status", "first")["status"] == "awaiting_review"
        assert read("status", "second")["status"] == "open"
        assert len(observed.read_text().splitlines()) == 1
        offline.unlink()
        launch[launch.index("--max-tickets") + 1] = "1"
    if outcome == "competing-completion":
        signal_file = root / "competing-completed"
        with subprocess.Popen(launch, cwd=root, env=dict(host_env, FORCE_COMPLETE=str(signal_file))) as launcher:
            deadline = time.monotonic() + 20
            while not observed.exists():
                assert time.monotonic() < deadline and launcher.poll() is None, "first worker did not start"
                time.sleep(0.05)
            successor = read("claim", "first", "--force")
            subprocess.run([cli, "--profile", "fixture", "complete", "first", "--token-file", "-"],
                           input=successor["token"], cwd=root, env=env, text=True, check=True)
            signal_file.touch()
            returncode = launcher.wait(timeout=120)
        result = subprocess.CompletedProcess(launch, returncode)
    else:
        result = subprocess.run(launch, cwd=root, env=host_env, timeout=120)
    events = [json.loads(row) for row in observed.read_text().splitlines()]
    first = read("status", "first")["status"]
    second = read("status", "second")["status"]
    if outcome == "crash":
        assert result.returncode and [e["ticket"] for e in events] == ["first"], events
        assert first == "claimed" and second == "open", (first, second)
        resumed = subprocess.check_output(
            [cli, "claim-next", "--lease-seconds", "60"], cwd=root, env=host_env, text=True)
        recovered = json.loads(resumed)
        assert recovered["resumed"] and recovered["generation"] == events[0]["generation"], recovered["task"]["id"]
    elif outcome in {"direct-crash", "competing-completion"}:
        assert result.returncode and [e["ticket"] for e in events] == ["first"], events
        assert first == "completed" and second == "open", (first, second)
        [retained] = pool.iterdir()
        assert retained.name.startswith("claim-"), retained
        receipt = json.loads((retained / "binding.json.exit.json").read_text())
        assert receipt["exit_status"] == (128 + signal.SIGKILL if outcome == "direct-crash" else 0), receipt
        if outcome == "direct-crash":
            launch[launch.index("--max-tickets") + 1] = "1"
            subprocess.run(launch, cwd=root, env=host_env, timeout=120, check=True)
            assert retained.is_dir() and read("status", "second")["status"] == "completed"
            events = [json.loads(row) for row in observed.read_text().splitlines()]
            assert [e["ticket"] for e in events] == ["first", "second"], events
        else:
            completion = read("revision", "first", "1")["completion"]
            assert completion["generation"] == successor["generation"] != events[0]["generation"], completion
    else:
        result.check_returncode()
        assert [e["ticket"] for e in events] == ["first", "second"], events
        assert events[0]["generation"] != events[1]["generation"] and events[0]["pid"] != events[1]["pid"], events
        assert first == {"review": "awaiting_review", "lost": "awaiting_review", "hold": "held",
                         "direct": "completed", "direct-stop": "completed", "direct-revised": "completed"}[outcome], first
        assert events[1]["first_status"] == first, events
        assert second == "completed", second
        retained = list(pool.iterdir())
        if outcome == "direct-stop":
            assert len(retained) == 1 and retained[0].name.startswith("completed-"), retained
            with closing(sqlite3.connect(retained[0] / "binding.json.sqlite3")) as db:
                assert db.execute("SELECT state, delivery FROM updates").fetchall() == [(None, "rejected")]
        else:
            assert not retained, retained
        if outcome == "direct-revised":
            assert read("revision", "first", "1")["completion"] is None
            assert read("revision", "first", "2")["completion"]["generation"] == events[0]["generation"]
    print(f"{outcome}: first={first}, second={second}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=["native", "worker"])
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--native-server", type=Path)
    options = parser.parse_args()
    if sys.platform != "linux" or os.environ.get("TIX_QA_PRIVATE_SESSION") != "1":
        parser.error("use the disposable Secret Service in qa/ordinary-handoff.sh")
    host = native if options.host == "native" else worker
    kwargs = {"executable": options.native_server.resolve()} if options.host == "native" and options.native_server else {}
    with tempfile.TemporaryDirectory(prefix="tix-handoff-") as directory:
        root = Path(directory)
        with host(root / "server", **kwargs) as url:
            subprocess.run(["cargo", "test", "--locked", "--manifest-path",
                            str(PLUGIN.parents[1] / "qa/Cargo.toml"), "--test", "claim_review",
                            "--test", "detached_claim_review"],
                           env=dict(os.environ, TIXOLOGY_TEST_URL=url), check=True)
            for outcome in ("review", "hold", "crash", "lost", "direct-stop", "direct", "direct-crash",
                            "competing-completion", "direct-revised"):
                case = root / outcome
                case.mkdir()
                exercise(url, options.cli.resolve(), case, outcome)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--interrupt-reply"]:
        sys.exit(interrupt_reply(sys.argv[2:]))
    if sys.argv[1:] == ["--fixture-host"]:
        fixture_host()
    else:
        main()
