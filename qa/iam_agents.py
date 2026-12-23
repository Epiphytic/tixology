"""Exercise agent directory authority with signed synthetic identities."""
import argparse
import json
import os
import subprocess
from urllib.request import urlopen
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter, time, sleep

from iam_requests import COLD, ORIGIN, fixture_principal, signed
from run import native, suite_worker
from signing import build_signer

AGENTS = "/v1/deployment/agents"
AGENT = AGENTS + "/assistant"


def exercise(listener, signer, profile):
    def send(method, route, body=None, actor=1, expect=200):
        return signed(listener, signer, method, route, body, actor=actor, expect=expect)

    with urlopen(listener + "/v1/deployment/agent-access", timeout=10) as page:
        assert b"agent-access.js" in page.read()
        assert "default-src 'none'" in page.headers["Content-Security-Policy"]
    with urlopen(listener + "/v1/deployment/agent-access.js", timeout=10) as script:
        assert b"window.nostr.signEvent" in script.read()

    send("POST", "/v1/deployment/epochs",
         {"id": "directory-owner", "recipient": fixture_principal(signer, 1)}, actor=3, expect=201)
    send("POST", AGENTS, {"id": "assistant", "name": "Test assistant"}, expect=201)
    send("GET", AGENT, actor=2, expect=404)
    send("GET", AGENT + "/converse", actor=2, expect=404)
    assert send("GET", AGENTS, actor=2)["agents"] == []
    send("POST", AGENT + "/grants", {
        "id": "reader", "principal": fixture_principal(signer, 2), "actions": ["discover"],
    }, expect=201)
    send("GET", AGENT, actor=2)
    send("GET", AGENT + "/converse", actor=2, expect=404)
    send("POST", AGENT + "/grants", {
        "id": "escalate", "principal": fixture_principal(signer, 2), "actions": ["administer"],
    }, actor=2, expect=404)
    send("POST", AGENT + "/grants/reader/revoke", {})
    send("GET", AGENT, actor=2, expect=404)

    def role(id, actor, level):
        send("POST", "/v1/deployment/roles", {
            "id": id, "parent_id": "directory-owner", "recipient": fixture_principal(signer, actor),
            "role": level, "project": "workspace",
        }, expect=201)

    role("viewer", 4, "viewer")
    role("contributor", 5, "contributor")
    send("POST", "/v1/deployment/grants", {
        "id": "read-only", "parent_id": "directory-owner", "recipient": fixture_principal(signer, 7),
        "project": "workspace", "branch": "/task/", "actions": ["read"],
    }, expect=201)
    send("POST", AGENT + "/grants", {
        "id": "project-grant", "project": "workspace", "minimum_role": "contributor",
        "actions": ["discover", "converse"],
    }, expect=201)
    context = AGENT + "/projects/workspace"
    send("GET", AGENT, actor=5, expect=404)
    send("GET", AGENT + "/projects/other/converse", actor=5, expect=404)
    send("GET", context + "/converse", actor=4, expect=404)
    send("GET", context + "/converse", actor=7, expect=404)
    assert send("GET", context + "/converse", actor=5) == {"allowed": True}
    assert send("GET", AGENTS + "/projects/workspace/directory", actor=5)["agents"][0]["id"] == "assistant"
    send("POST", "/v1/deployment/grants/contributor/revoke", {})
    send("GET", context + "/converse", actor=5, expect=404)

    expires = int(time()) + 3
    send("POST", AGENT + "/grants", {
        "id": "short", "principal": fixture_principal(signer, 2), "actions": ["converse"],
        "expires_at": expires,
    }, expect=201)
    send("GET", AGENT + "/converse", actor=2)
    sleep(max(0, expires - time() + 0.1))
    send("GET", AGENT + "/converse", actor=2, expect=404)
    assert len(send("GET", AGENT + "/grants")["grants"]) == 3


    if profile:
        start = perf_counter()
        for index in range(255):
            send("POST", AGENTS, {"id": f"agent-{index}", "name": "Fixture agent"}, expect=201)
        send("POST", AGENTS, {"id": "over-capacity", "name": "Fixture agent"}, expect=409)
        for index in range(253):
            send("POST", AGENT + "/grants", {
                "id": f"grant-{index}", "project": "workspace", "minimum_role": "maintainer",
                "actions": ["discover"],
            }, expect=201)
        send("POST", AGENT + "/grants", {
            "id": "over-capacity", "project": "workspace", "minimum_role": "maintainer",
            "actions": ["discover"],
        }, expect=409)
        setup = perf_counter() - start
        start = perf_counter()
        for _ in range(10):
            assert len(send("GET", AGENTS)["agents"]) == 256
            assert send("GET", AGENTS + "/projects/workspace/directory", actor=4)["agents"] == []
            send("GET", context + "/converse", actor=4, expect=404)
        print(f"256 agents + 256 grants in {setup:.3f}s, 30 signed reads in {perf_counter() - start:.3f}s")


def exercise_cli(listener, cli, signer):
    def command(actor, *args, denied=False):
        result = subprocess.run(
            [cli, "--origin", listener, "access", "agent", *args],
            capture_output=True, text=True, timeout=15,
            env={**os.environ, "TIXOLOGY_SECRET_KEY": f"{actor:064x}"},
        )
        assert (result.returncode != 0) == denied, (args, result.stderr)
        return None if denied else json.loads(result.stdout)

    command(3, "register", "cli-agent", "CLI agent")
    command(2, "inspect", "cli-agent", denied=True)
    command(3, "grant", "cli-agent", "one", "--principal", fixture_principal(signer, 2),
            "--action", "discover")
    assert command(2, "list")["agents"] == [{"id": "cli-agent", "name": "CLI agent"}]
    assert command(3, "inspect", "cli-agent", "--grants")["grants"][0]["id"] == "one"
    command(3, "grant", "cli-agent", "two", "--recipient-project", "workspace",
            "--minimum-role", "contributor", "--action", "converse")
    assert command(3, "inspect", "cli-agent", "--grants")["grants"][1]["project"] == "workspace"
    command(3, "revoke", "cli-agent", "one")
    command(2, "inspect", "cli-agent", denied=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=["sqlite", "workerd"])
    parser.add_argument("--native", type=Path)
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--profile", action="store_true")
    args = parser.parse_args()
    signer = build_signer()
    for name, launch in [("sqlite", native), ("workerd", suite_worker())]:
        if args.host and args.host != name:
            continue
        with TemporaryDirectory() as directory:
            options = {"cold_root": COLD, "advertised_origin": ORIGIN}
            if name == "sqlite" and args.native:
                options["executable"] = args.native
            with launch(Path(directory), **options) as listener:
                exercise(listener, signer, args.profile)
            print(name, "agent grant lifecycle passed", flush=True)
    if args.cli:
        with TemporaryDirectory() as directory:
            with native(Path(directory), cold_root=COLD, executable=args.native) as listener:
                exercise_cli(listener, args.cli, signer)
            print("CLI agent grant lifecycle passed", flush=True)
