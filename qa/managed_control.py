"""Recover signed command receipts across lost acknowledgements and broker restarts."""

import argparse
from functools import partial
from http.client import RemoteDisconnected
import json
import os
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import monotonic, time

from managed_commands import BASE, PATH, build_binary, clients, install_helper, private_cli
from managed_stream import OPERATOR, ONTOLOGY, PROJECT, TASK, native, signed, suite_worker
from rdf_stage import hosted
from signing import build_signer


def exercise(root, proxy, origin, restart, signer, cli, binary, harness):
    api = partial(signed, origin, signer)
    api("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expect=201)
    api("POST", PROJECT + "/nodes", {
        "id": TASK, "path": "/task/stream-task/", "title": TASK,
    }, expect=201)
    api("POST", PROJECT + "/grants", {
        "id": "worker", "parent_id": "root-task", "recipient": ONTOLOGY,
        "branch": "/task/stream-task/", "actions": ["read", "claim"], "delegable": False,
    }, expect=201)
    lease = api("POST", BASE + "/claim", {"lease_seconds": 900}, actor=4)
    pin = dict(grant="build-1", issuer=OPERATOR, target=ONTOLOGY, command="build",
               audience="host-one", generation=lease["generation"])
    expires = int(time() * 1000) + 600000
    api("POST", PATH + "/grants", dict(pin, expires_at=expires + 60000), expect=201)
    secrets = [lease["token"].encode(), b"Authorization:", b"Nostr ",
               *(f"{actor:064x}".encode() for actor in (1, 4))]

    def audit(*outputs):
        for output in outputs:
            assert not any(secret in output for secret in secrets), "credential in output"

    invoke, _, note, payload, digest = clients(
        root, origin, private_cli(root, cli), install_helper(root, binary), harness, pin, audit)
    issuer = partial(invoke, "issuer")
    target = partial(invoke, "target")
    request = dict(pin, payload=payload, digest=digest, operation="lost", expires_at=expires)
    observations = proxy.observations
    start = len(observations)
    proxy.drop_once.add(PATH)
    try:
        api("POST", PATH, request, expect=201)
    except RemoteDisconnected:
        assert observations[-1][:3] == ("POST", PATH, 201) and not proxy.drop_once
    else:
        raise AssertionError("the successful submission was acknowledged")
    submitted = issuer("result", "lost")
    assert submitted["state"] == "submitted" and submitted["version"] == 1
    api("POST", PATH, request, expect=409)
    operations = {"lost"}
    for index in range(31):
        op = f"batch-{index}"
        api("POST", PATH, dict(request, operation=op), expect=201)
        operations.add(op)
    api("POST", PATH, dict(request, operation="overflow"), expect=429)
    before = monotonic()
    restart()
    resumed = monotonic()
    offset = len(observations)
    backlog = target("pending")
    rows = backlog["items"]
    assert len(rows) == 32 and {row["operation"] for row in rows} == operations
    assert len(observations) == offset + 1
    receipts = {}
    for row in rows:
        op = row["operation"]
        assert row["payload"] == payload and row["digest"] == digest
        for version, action in enumerate(("accept", "run", "finish"), 1):
            extra = ["--outcome", "succeeded", "--result-file", note] if version == 3 else []
            row = target(action, op, "--version", version, "--digest", digest, *extra)
            assert row["version"] == version + 1
        assert row["state"] == "succeeded" and row["result"] == "fixture result"
        receipts[op] = row
    drained = monotonic() - resumed
    count = len(observations) - offset
    assert count == 97, count
    restart()
    for op, receipt in receipts.items():
        assert issuer("result", op) == receipt
    api("POST", PATH, request, expect=409)
    api("POST", PATH, dict(request, operation="revoked"), expect=201)
    proof = dict(grant=pin["grant"], generation=pin["generation"], digest=digest, version=1)
    api("POST", PATH + "/grants/build-1/revoke", {})
    for method, path, actor, body in [
        ("GET", PATH + "/lost", 1, None),
        ("POST", PATH + "/revoked/accept", 4, proof),
        ("POST", PATH + "/revoked/run", 4, dict(proof, version=2)),
    ]:
        denied = api(method, path, body, actor=actor, expect=404, raw=True)
        audit(denied)
        assert b"package" not in denied and b"fixture result" not in denied
    assert api("GET", PATH, actor=4)["items"] == []
    log = json.dumps(observations).encode()
    audit(log)
    assert b"package" not in log and b"fixture result" not in log
    durations = [entry[-1] for entry in observations[start:]]
    assert len(durations) == 171, len(durations)
    print(f"{len(durations)} control requests, median upstream {median(durations):.2f}ms, "
          f"max {max(durations):.2f}ms. Restart {resumed-before:.3f}s. "
          f"Recovered 32 in {drained:.3f}s ({count} requests). "
          "32 durable receipts, redaction and revocation verified.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=["sqlite", "workerd"])
    args = parser.parse_args()
    for key in list(os.environ):
        if key.startswith("TIXOLOGY_"):
            del os.environ[key]
    cli = build_binary("cli", "tixology")
    binary = build_binary("agent-command-cli", "tix-agent-command")
    harness = build_binary("cli", "tixology", test=True)
    host = native if args.host == "sqlite" else suite_worker()
    home = Path("/root") if os.geteuid() == 0 and Path("/root").is_dir() else Path.home()
    with TemporaryDirectory(prefix="control-", dir=home) as directory:
        root = Path(directory).resolve()
        os.environ["CLOUDFLARE_DEV_REGISTRY_PATH"] = str(root / "registry")
        with hosted(host, root / "server", crash_on_exit=True) as (proxy, origin, restart):
            exercise(root, proxy, origin, restart, build_signer(), cli, binary, harness)
