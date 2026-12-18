"""Exercise the real subscriber and Tix CLI against disposable signed streams."""

import argparse
from functools import partial
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, time

from managed_stream import OPERATOR, ONTOLOGY, PATH, PROJECT, TASK, native, sign, signed, suite_worker
from signing import build_signer


def private(path, payload):
    with path.open("x") as stream:
        os.fchmod(stream.fileno(), 0o600)
        json.dump(payload, stream)
    return path


def exercise(root, origin, signer, cli, router, harness):
    context = dict(role="worker", project="stream-test", task=TASK, workflow="demo",
                   supervisor="local", lifecycle="running")
    pin = dict(project="stream-test", task=TASK, publisher=OPERATOR, reader=ONTOLOGY,
               generation=1, selector=context)
    policy = private(root / "policy.json", dict(origin=origin, profile="fixture",
                     tix=str(cli), pin=pin))
    current = private(root / "context.json", context)

    def invoke(*args, allow_failure=False):
        command = [str(router), "--state", str(root / "inbox"), *map(str, args)]
        result = subprocess.run(
            [harness, "--exact", "session::tests::isolated_exact_claim_session", "--quiet", "--nocapture"],
            timeout=30, cwd=root, capture_output=True, env={
                "PATH": os.environ["PATH"], "HOME": str(root),
                "XDG_CONFIG_HOME": str(root), "XDG_STATE_HOME": str(root),
                "TIX_TEST_SESSION_COMMAND": json.dumps(command), "TIX_TEST_SESSION_KEY": "4",
                "TIXOLOGY_PROFILE": "fixture", "TIXOLOGY_ORIGIN": origin,
                "TIXOLOGY_PROJECT": "stream-test", "TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE": "1",
            },
        )
        if result.returncode and not allow_failure:
            raise AssertionError((args, result.stderr))
        return [json.loads(line) for line in result.stdout.removeprefix(b"\nrunning 1 test\n").splitlines()]

    api = partial(signed, origin, signer)
    api("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expect=201)
    api("POST", PROJECT + "/nodes", {
        "id": TASK, "path": "/task/stream-task/", "title": TASK,
    }, expect=201)
    api("POST", PROJECT + "/grants", {
        "id": "reader", "parent_id": "root-task", "recipient": ONTOLOGY,
        "branch": "/task/stream-task/", "actions": ["read"], "delegable": False,
    }, expect=201)
    invoke("init", "--policy", policy)
    poll = ("poll", "--context", current, "--page-size", "16")
    assert invoke(*poll)[0]["wake"] is None
    # No router process is alive while the producer sends this burst.
    for i in range(1, 51):
        kind = "ticket_edit" if i <= 47 else "comment" if i < 50 else "response"
        reference = dict(kind=kind, id="ticket" if i <= 47 else f"notice-{i}")
        event = sign(signer, "event", sequence=i, operation_key=f"op-{i}",
                     expires_at=int(time() * 1000) + 300000, reference=reference)
        api("POST", PATH, event)
    started = monotonic()
    wake = invoke(*poll)[0]["wake"]
    elapsed = monotonic() - started
    assert wake is not None and invoke(*poll)[0]["wake"] is None
    pending = invoke("pending")[0]
    assert [row["sequence"] for row in pending] == [47, 48, 49], pending
    assert invoke("status")[0]["sequence"] == 50
    for item in pending:
        invoke("ack", str(item["id"]))
    invoke("ack-wake", str(wake))
    assert not invoke("pending")[0]
    rounds = invoke("run", "--context", current, "--period-ms", "1000", "--cycles", "2")
    assert len(rounds) == 2 and not any(row["wake"] for row in rounds)
    api("POST", PROJECT + "/grants/reader/revoke")
    invoke(*poll, allow_failure=True)
    held = invoke("status")[0]
    assert held["held"] and held["sequence"] == 50 and held["wake"] is None, held
    print(f"50 offline references in {elapsed:.3f}s, one wake, three pending, two idle rounds, revocation held")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=["sqlite", "workerd"])
    parser.add_argument("cli", type=Path)
    parser.add_argument("router", type=Path)
    parser.add_argument("harness", type=Path)
    args = parser.parse_args()
    host = native if args.host == "sqlite" else suite_worker()
    with TemporaryDirectory(prefix="routing-", dir=Path.home()) as directory:
        root = Path(directory).resolve()
        with host(root / "server") as origin:
            exercise(root, origin, build_signer(), args.cli.resolve(), args.router.resolve(), args.harness.resolve())
