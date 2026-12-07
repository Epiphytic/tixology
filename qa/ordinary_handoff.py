"""Exercise ordinary agent-launch --loop with a real CLI, scoped signers and a disposable server.

Run from qa/ordinary-handoff.sh or inside a private Linux Secret Service. Only the model
process is scripted. Every claim, hook, heartbeat and status check uses the real service.
"""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

from run import native, worker

PLUGIN = Path(__file__).resolve().parents[1] / "integrations/agent-turn"
ARTIFACT = "a" * 40


def fixture_host():
    binding = json.loads(Path(os.environ["TIXOLOGY_TURN_BINDING"]).read_text())
    ticket = binding["ticket"]
    with Path(os.environ["OBSERVED_HOSTS"]).open("a") as events:
        print(json.dumps([ticket, binding["generation"], os.getpid()]), file=events)
    hook = [sys.executable, os.environ["TIXOLOGY_TURN_HOOK"]]
    if ticket == "first":
        if os.environ["OUTCOME"] == "hold":
            subprocess.run([*hook, "prepare-hold-handoff", os.environ["NEXT_OWNER"],
                            "External qualification is pending"], check=True)
        else:
            subprocess.run([*hook, "prepare-review-handoff", ARTIFACT,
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
    identity = read("subagent", "new", "--operation", "builder", "--nogrants",
                    "--grant", "claim:/task/", "--grant", "read:/task/")["identity"]
    observed = root / "hosts"
    pool = root / "pool"
    pool.mkdir(mode=0o700)
    host_env = dict(env, TIXOLOGY_PROFILE=identity["profile"], TIXOLOGY_TURN_BINARY=str(cli),
                    OUTCOME=outcome, OBSERVED_HOSTS=str(observed), NEXT_OWNER=call("pubkey"))
    launch = [sys.executable, PLUGIN / "scripts/agent-launch.py", "--loop", pool,
              "--max-tickets", "2", "--", sys.executable, Path(__file__).resolve(), "--fixture-host"]
    result = subprocess.run(launch, cwd=root, env=host_env, timeout=120)
    events = [json.loads(row) for row in observed.read_text().splitlines()]
    first = read("status", "first")["status"]
    second = read("status", "second")["status"]
    if outcome == "crash":
        assert result.returncode and [e[0] for e in events] == ["first"], events
        assert first == "claimed" and second == "open", (first, second)
        resumed = subprocess.check_output(
            [cli, "claim-next", "--lease-seconds", "60"], cwd=root, env=host_env, text=True)
        recovered = json.loads(resumed)
        assert recovered["resumed"] and recovered["generation"] == events[0][1], recovered["task"]["id"]
    else:
        result.check_returncode()
        assert [e[0] for e in events] == ["first", "second"], events
        assert events[0][1] != events[1][1] and events[0][2] != events[1][2], events
        assert first == {"review": "awaiting_review", "hold": "held"}[outcome], first
        assert second == "completed", second
    print(f"{outcome}: {events[0][0]}={first}, second={second}", flush=True)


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
            for outcome in ("review", "hold", "crash"):
                case = root / outcome
                case.mkdir()
                exercise(url, options.cli.resolve(), case, outcome)


if __name__ == "__main__":
    if sys.argv[1:] == ["--fixture-host"]:
        fixture_host()
    else:
        main()
