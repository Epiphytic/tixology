"""Reconcile the same supervisor command across disposable signing sessions."""

import argparse
from functools import partial
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, time

from workflow_rework_profile import PHASE_REVIEWER as SUPERVISOR
from managed_commands import (
    BASE, ONTOLOGY, OPERATOR, PATH, PROJECT, TASK, build_binary, build_signer, clients,
    native, private_cli, signed, suite_worker,
)


def exercise(root, origin, signer, cli, command, adapter, harness):
    api = partial(signed, origin, signer)
    api("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expect=201)
    api("POST", PROJECT + "/nodes", dict(id=TASK, path=f"/task/{TASK}/", title=TASK), expect=201)
    api("POST", PROJECT + "/grants", {
        "id": "worker", "parent_id": "root-task", "recipient": ONTOLOGY,
        "branch": f"/task/{TASK}/", "actions": ["read", "claim"], "delegable": False,
    }, expect=201)
    api("POST", PROJECT + "/grants", {
        "id": "supervisor", "parent_id": "root-task", "recipient": SUPERVISOR,
        "branch": f"/task/{TASK}/", "actions": ["read"], "delegable": False,
    }, expect=201)
    lease = api("POST", BASE + "/claim", {"lease_seconds": 600}, actor=4)
    pin = dict(grant="restart-1", issuer=SUPERVISOR, target=ONTOLOGY, command="restart",
               audience="host-one", generation=lease["generation"])
    deadline = int(time() * 1000) + 120000
    api("POST", PATH + "/grants", dict(pin, expires_at=deadline + 30000), expect=201)
    installed = private_cli(root, cli)
    tool = root / "tix-agent-command"
    tool.write_bytes(command.read_bytes())
    tool.chmod(0o700)
    invoke, _, note, _, _ = clients(root, origin, installed, tool, harness, pin)
    payload = json.dumps(dict(choice="specialist", event="failure", agent="builder",
                              agent_generation=1, desired_revision=3),
                         separators=(",", ":"), sort_keys=True)
    digest = sha256(payload.encode()).hexdigest()
    request = dict(pin, task=TASK, project="stream-test", operation="restart-worker",
                   payload=payload, digest=digest, expires_at=deadline)

    def supervisor(verb, *, discard=False, refused=False, **change):
        # Each run gets its own process and signing socket. Discard the first
        # reply at the caller before restarting under the same scoped identity.
        args = [str(adapter), "--executable", str(tool), "--policy", str(root / "issuer"), verb]
        result = subprocess.run(
            [harness, "--exact", "session::tests::isolated_exact_claim_session", "--quiet", "--nocapture"],
            input=(json.dumps({**request, **change}) + "\n").encode(), timeout=30, cwd=root,
            stdout=subprocess.DEVNULL if discard else subprocess.PIPE, stderr=subprocess.PIPE,
            env={"PATH": os.environ["PATH"], "HOME": str(root), "XDG_CONFIG_HOME": str(root),
                 "XDG_STATE_HOME": str(root), "TIX_TEST_SESSION_COMMAND": json.dumps(args),
                 "TIX_TEST_SESSION_KEY": "2", "TIXOLOGY_PROFILE": "issuer", "TIXOLOGY_ORIGIN": origin,
                 "TIXOLOGY_PROJECT": "stream-test", "TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE": "1"},
        )
        assert result.returncode >= 0 and bool(result.returncode) == refused, (verb, result.returncode)
        if not (discard or refused):
            return json.loads(result.stdout.removeprefix(b"\nrunning 1 test\n"))

    supervisor("send", audience="unapproved", refused=True)
    assert not api("GET", PATH, actor=4)["items"]
    start = monotonic()
    supervisor("send", discard=True)
    submitted = supervisor("result")
    assert submitted["state"] == "submitted" and submitted["version"] == 1
    [pending] = api("GET", PATH, actor=4)["items"]
    assert pending["payload"] == payload
    assert pending["operation"] == request["operation"] and pending["digest"] == digest
    changed = payload.replace('"desired_revision":3', '"desired_revision":4')
    supervisor("result", payload=changed, digest=sha256(changed.encode()).hexdigest(), refused=True)
    row = submitted
    for action in ("accept", "run", "finish"):
        extra = ["--outcome", "succeeded", "--result-file", note] if action == "finish" else []
        row = invoke("target", action, request["operation"], "--version", row["version"],
                     "--digest", digest, *extra)
    assert row == supervisor("result") == api("GET", PATH + "/" + request["operation"], actor=2)
    assert row["version"] == 4 and row["state"] == "succeeded"
    assert not api("GET", PATH, actor=4)["items"]
    print(f"One completed command after reply loss in {monotonic()-start:.3f}s")
    api("POST", PATH + "/grants/restart-1/revoke", {})
    supervisor("result", refused=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=["sqlite", "workerd"])
    args = parser.parse_args()
    cli = build_binary("cli", "tixology")
    command = build_binary("agent-command-cli", "tix-agent-command")
    harness = build_binary("cli", "tixology", test=True)
    adapter = build_binary("agent-supervisor-broker", "tix-agent-supervisor-broker")
    host = native if args.host == "sqlite" else suite_worker()
    home = Path("/root") if os.geteuid() == 0 and Path("/root").is_dir() else Path.home()
    with TemporaryDirectory(prefix="sup-", dir=home) as directory:
        root = Path(directory).resolve()
        with host(root / "server") as origin:
            exercise(root, origin, build_signer(), cli, command, adapter, harness)
