"""Exercise agent directory authority with signed synthetic identities."""
import argparse
import json
import os
import subprocess
from urllib.error import HTTPError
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

    try:
        with urlopen(listener + AGENTS, timeout=10):
            raise AssertionError("unsigned directory request succeeded")
    except HTTPError as denied:
        with denied:
            assert denied.code == 401
            assert denied.headers.get("Cache-Control") == "private, no-store"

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


def exercise_issuer_authority(listener, signer):
    def send(method, suffix, actor, body=None, expect=200):
        return signed(listener, signer, method, "/v1/deployment" + suffix,
                      body, actor=actor, expect=expect)

    def key(actor):
        return fixture_principal(signer, actor)

    def admin(id, recipient, actor=3, parent=None):
        body = {"id": id, "recipient": key(recipient), "role": "deployment-superuser"}
        if parent:
            body["parent_id"] = parent
        send("POST", "/roles", actor, body, 201)

    def grant(id, recipient, issuer, *actions):
        send("POST", "/agents/recovery/grants", issuer,
             {"id": id, "principal": key(recipient), "actions": list(actions)}, 201)

    agent = "/agents/recovery"
    admin("parent", 8)
    admin("owner", 1, 8, "parent")
    admin("independent", 9)
    send("POST", "/agents", 1, {"id": "recovery", "name": "Recovery agent"}, 201)
    send("GET", agent + "/converse", 1)
    send("GET", agent + "/converse", 9, expect=404)
    grant("dependent", 2, 1, "discover", "converse", "administer", "configure")
    grant("withdrawn", 4, 1, "discover")
    grant("independent", 5, 9, "discover", "converse")
    send("POST", agent + "/grants/withdrawn/revoke", 1, {})
    send("GET", agent + "/converse", 2)
    send("POST", "/roles", 9, {
        "id": "project-viewer", "parent_id": "independent", "recipient": key(4),
        "role": "viewer", "project": "workspace",
    }, 201)
    send("POST", agent + "/grants", 1, {
        "id": "dependent-project", "project": "workspace", "minimum_role": "viewer",
        "actions": ["discover", "converse"],
    }, 201)
    project_route = agent + "/projects/workspace/converse"
    send("GET", project_route, 4)

    send("POST", "/grants", 9, {
        "id": "legacy-unrestricted", "parent_id": "independent", "recipient": key(1),
    }, 201)
    send("POST", "/grants/parent/revoke", 3, {})
    send("GET", project_route, 4, expect=404)
    for actor in (1, 2):
        hidden = send("GET", agent, actor, expect=404)
        assert hidden == send("GET", "/agents/unknown", actor, expect=404)
        assert send("GET", "/agents", actor)["agents"] == []
        assert send("GET", "/agents/projects/workspace/directory", actor)["agents"] == []
        send("GET", agent + "/converse", actor, expect=404)
        send("GET", agent + "/grants", actor, expect=404)
        send("POST", agent + "/configure", actor, {"name": "Unauthorized"}, 404)
        send("POST", agent + "/grants/dependent/revoke", actor, {}, 404)
        send("POST", agent + "/grants", actor,
             {"id": "unauthorized", "principal": key(7), "actions": ["discover"]}, 404)
        send("POST", "/agents", actor, {"id": "unauthorized", "name": "Unauthorized"}, 404)
    send("GET", agent + "/converse", 5)

    admin("replacement", 10)
    send("POST", agent + "/configure", 10, {"name": "Recovered"})
    send("GET", agent + "/converse", 10, expect=404)
    send("GET", agent + "/converse", 2, expect=404)
    grant("former-owner", 1, 10, "discover")
    assert send("GET", agent, 1)["name"] == "Recovered"
    send("GET", agent + "/converse", 1, expect=404)

    admin("restored-owner", 1)
    send("GET", agent + "/converse", 2)
    send("GET", agent, 4, expect=404)
    send("GET", project_route, 4)

    expires = int(time()) + 4
    send("POST", "/epochs", 3, {"id": "expiring", "recipient": key(6), "expires_at": expires}, 201)
    grant("expiring", 7, 6, "discover", "converse")
    send("POST", "/agents", 6, {"id": "expiring-owner", "name": "Expiring owner"}, 201)
    send("GET", "/agents/expiring-owner/converse", 6)
    send("GET", agent + "/converse", 7)
    sleep(max(0, expires - time() + 0.1))
    send("GET", "/agents/expiring-owner/converse", 6, expect=404)
    assert send("GET", "/agents", 6)["agents"] == []
    send("GET", agent + "/converse", 7, expect=404)
    assert send("GET", "/agents", 7)["agents"] == []
    send("GET", agent + "/converse", 5)

    send("POST", "/grants/independent/revoke", 3, {})
    send("GET", agent + "/converse", 5, expect=404)
    send("GET", agent + "/converse", 2)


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
        with TemporaryDirectory() as directory:
            with launch(Path(directory), **options) as listener:
                exercise_issuer_authority(listener, signer)
            print(name, "issuer authority lifecycle passed", flush=True)
    if args.cli:
        with TemporaryDirectory() as directory:
            with native(Path(directory), cold_root=COLD, executable=args.native) as listener:
                exercise_cli(listener, args.cli, signer)
            print("CLI agent grant lifecycle passed", flush=True)
