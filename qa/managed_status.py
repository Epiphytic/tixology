"""Qualify signed, on-demand host observations without starting a coding process."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time

from managed_commands import OPERATOR, ONTOLOGY, TASK, build_binary, install_helper, private_cli
from managed_stream import native, signed, suite_worker
from signing import build_signer


PROJECT = "/projects/project"
BASE = f"{PROJECT}/tasks/{TASK}"
PATH = BASE + "/managed-commands"
STATUS = BASE + "/managed-status"
HOST = STATUS + "/host"


def private(path, value):
    with path.open("x") as stream:
        os.fchmod(stream.fileno(), 0o600)
        json.dump(value, stream)


def ms():
    return int(time()*1000)


def setup(api):
    api("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expect=201)
    api("POST", PROJECT + "/nodes", {
        "id": TASK, "path": "/task/stream-task/", "title": TASK,
    }, expect=201)
    api("POST", PROJECT + "/grants", {
        "id": "worker", "parent_id": "root-task", "recipient": ONTOLOGY,
        "branch": "/task/stream-task/", "actions": ["read", "claim"], "delegable": False,
    }, expect=201)
    binding = dict(host="host", reporter=ONTOLOGY, reader=OPERATOR)
    api("POST", STATUS + "/grants", dict(binding, expires_at=ms()+300000), expect=201)
    api("GET", STATUS + "/missing", expect=404)
    api("GET", HOST, actor=4, expect=404)
    assert api("GET", HOST)["status"] == "unknown"
    lease = api("POST", BASE + "/claim", {"lease_seconds": 300}, actor=4)
    grant = dict(issuer=OPERATOR, target=ONTOLOGY, command="build", audience="host",
                 generation=lease["generation"], grant="command")
    api("POST", PATH + "/grants", dict(grant, expires_at=ms()+180000), expect=201)
    payload = "private-command-data"
    api("POST", PATH, dict(grant, payload=payload, digest=sha256(payload.encode()).hexdigest(),
                           operation="pending", expires_at=ms()+120000), expect=201)
    return binding


def exercise(root, origin, cli, binary, harness, daemon, fixture):
    api = partial(signed, origin, build_signer())
    binding = setup(api)
    data = root / "daemon"
    data.mkdir(mode=0o700)
    installed = install_helper(root, daemon)
    binary = install_helper(root, binary)
    pin = dict(binding, origin=origin, project="project", task=TASK, tix=str(private_cli(root, cli)))
    private(root / "reader", dict(pin, profile="reader", actor="reader"))
    private(root / "reporter", dict(pin, profile="reporter", actor="reporter",
                                    daemon=str(installed), root=str(data)))

    def invoke(role, *args):
        command = [str(binary), "--policy", str(root / role), *args]
        if args == ("list",):
            command = [pin["tix"], "agent", "list-shared", "--policy", str(root / role)]
        result = subprocess.run(
            [harness, "--exact", "session::tests::isolated_exact_claim_session", "--quiet", "--nocapture"],
            cwd=root, capture_output=True, timeout=40, env={
                "PATH": os.environ["PATH"], "HOME": str(root),
                "XDG_CONFIG_HOME": str(root), "XDG_STATE_HOME": str(root),
                "TIX_TEST_SESSION_COMMAND": json.dumps(command),
                "TIX_TEST_SESSION_KEY": "4" if role == "reporter" else "1",
                "TIXOLOGY_PROFILE": role, "TIXOLOGY_ORIGIN": origin,
                "TIXOLOGY_PROJECT": "project", "TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE": "1",
            },
        )
        assert result.returncode == 0, (role, args, result.stderr)
        assert b"private-command-data" not in result.stdout and b"private-lease" not in result.stdout
        row = json.loads(result.stdout.removeprefix(b"\nrunning 1 test\n"))
        if args == ("list",):
            assert row["action"] == "list-shared" and row["outcome"] == "ok"
            return row["result"]
        return row

    reader = partial(invoke, "reader")
    report = partial(invoke, "reporter", "report")
    assert reader("list")["items"][0]["status"] == "unknown"
    assert not report()["reported"]
    agents = ["active", "idle", "held", "unregistered"]
    private(data / "config.json", dict(agents=[dict(id=name) for name in agents]))
    policy = json.loads(subprocess.check_output([fixture, "policy"]))
    private(data / "lifecycle-policy.json", policy)
    local = [installed, "--root", data]

    def call(*args, payload=None):
        return json.loads(subprocess.check_output([*local, *args], input=payload, timeout=5))

    call("lifecycle-init")
    daemon_process = subprocess.Popen([*local, "run"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    try:
        for _ in range(200):
            if (data / "control.sock").exists():
                break
            sleep(.02)
        def local_agent(action):
            row = json.loads(subprocess.check_output(
                [pin["tix"], "agent", action, "--root", data], timeout=5))
            assert row["schema"] == "tix.agent.v1" and row["outcome"] == "ok"
            return row["result"]

        assert local_agent("list")["pid"] == daemon_process.pid
        previous = local_agent("effective-config")
        assert previous["agents"] == sorted(agents)
        staged = data / "staged"
        private(staged, dict(agents=[dict(id=name) for name in [*agents, "extra"]]))
        staged.replace(data / "config.json")
        assert local_agent("effective-config") == previous
        local_agent("scale")
        scaled = local_agent("effective-config")
        assert scaled["revision"] > previous["revision"] and "extra" in scaled["agents"]
        private(staged, dict(agents=[dict(id=name) for name in agents]))
        staged.replace(data / "config.json")
        local_agent("configure")
        assert local_agent("effective-config")["agents"] == sorted(agents)
        epoch = call("lifecycle-status", "idle")["epoch"]

        def signed_local(agent, sequence, kind="control", **fields):
            now = ms()
            message = dict(project="project", host="host", agent=agent, generation=1, epoch=epoch,
                           sequence=sequence, issued_at=now, expires_at=now+policy["ttl_ms"], **fields)
            body = subprocess.check_output([fixture, kind], input=json.dumps(message).encode())
            if kind == "report":
                call("lifecycle-report", payload=body)
                return
            path = root / f"control-{sequence}"
            private(path, json.loads(body))
            action = "sleep" if fields["action"] == "hold" else "enroll"
            command = [pin["tix"], "agent", action, "--root", data, "--signed", path]
            preview = json.loads(subprocess.check_output([*command, "--dry-run"], timeout=5))
            assert preview["outcome"] == "planned" and preview["result"] is None
            response = json.loads(subprocess.check_output(command, timeout=5))
            assert response["action"] == action and response["outcome"] == "ok"
            assert response["args"] == preview["args"] and response["signed_input"]

        assignment = dict(task=TASK, runtime="sol", lease=dict(id="private-lease", generation=42,
                                                              expires_at=ms()+120000))
        for i, agent in enumerate(agents[:3], 1):
            signed_local(agent, i, action={"register": {
                "desired_revision": 1, "assignment": assignment if agent == "active" else None}})
        signed_local("held", 4, action="hold")
        for name in ("idle", "active"):
            signed_local(name, 1, "report", progress=7, state="working" if name == "active" else "waiting",
                         runtime_versions={"sol": "1.2.3"}, acked_revision=1)
        started = monotonic()
        nonce = reader("refresh")["nonce"]
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(reader, "follow", nonce)
            sleep(.2)
            report()
            current = future.result()
        elapsed = monotonic() - started
        assert current["status"] == "current" and current["pending_commands"] == 1, current
        snapshot = current["snapshot"]
        assert snapshot["version"] and snapshot["observed_at"] and current["received_at"]
        rows = {row["id"]: row for row in snapshot["agents"]}
        assert [rows[a]["state"] for a in agents] == ["active", "idle", "held", "unknown"], rows
        assert rows["active"]["version"] == "1.2.3"
        assert rows["active"]["progress"] == 7 and rows["active"]["reported_at"]
        assert reader("get")["status"] == "cached"
        assert not report()["reported"]
        assert call("status")["pid"] == daemon_process.pid
    finally:
        daemon_process.terminate()
        daemon_process.wait(timeout=10)
    sleep(15.2)
    assert reader("get")["status"] == "disconnected"
    api("POST", STATUS + "/grants/host/revoke", {})
    api("GET", HOST, expect=404)
    print(f"Signed refresh and follow in {elapsed:.3f}s with four agents and one pending command."
          " Cached, missing, disconnected and revoked states verified.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=["sqlite", "workerd"])
    args = parser.parse_args()
    cli = build_binary("cli", "tixology")
    harness = build_binary("cli", "tixology", test=True)
    daemon = build_binary("agentd", "tix-agentd")
    output = subprocess.check_output(["cargo", "build", "--locked", "--manifest-path",
                                      "crates/agent-host/Cargo.toml", "--example", "lifecycle_fixture",
                                      "--message-format=json-render-diagnostics"])
    fixture, = [Path(a["executable"]) for a in map(json.loads, output.splitlines()) if a.get("executable")]
    binary = build_binary("agent-status-cli", "tix-agent-status")
    host = native if args.host == "sqlite" else suite_worker()
    home = Path("/root") if os.geteuid() == 0 and Path("/root").is_dir() else Path.home()
    with TemporaryDirectory(prefix="st-", dir=home) as tmp:
        root = Path(tmp).resolve()
        with host(root / "server") as origin:
            exercise(root, origin, cli, binary, harness, daemon, fixture)
