# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1"]
# ///
"""Exercise atomic phase-child dependency creation with signed requests."""
from argparse import ArgumentParser
import json
from coincurve import PrivateKey
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from run import native, worker
from workspace_artifacts import OPERATOR, build_signer, signed
from artifact_retention_audit import request
from signing import authorize

def exercise(origin, signer):
    def send(method, route, body=None, **options):
        return signed(origin, signer, method, "/projects/append" + route, body, **options)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    send("POST", "/phases", {"id": "delivery", "path": "/task/delivery/"}, expect=201)
    send("POST", "/phases", {"id": "later", "path": "/task/later/"}, expect=201)
    send("POST", "/phases/later/prerequisites", {"phase": "delivery"}, expect=201)
    send("POST", "/nodes", {"id": "later-task", "title": "Later", "path": "/task/later/later-task/"}, expect=201)
    cyclic = {"id": "cyclic", "title": "Cyclic", "path": "/task/delivery/cyclic/", "depends_on": ["later-task"]}
    send("POST", "/nodes", cyclic, expect=409)
    send("GET", "/nodes/cyclic", expect=404)

    member = PrivateKey.from_int(2).public_key_xonly.format().hex()
    send("POST", "/grants", {"id": "phase-writer", "parent_id": "root-task", "recipient": member,
                            "branch": "/task/delivery/", "actions": ["read", "write"], "delegable": False}, expect=201)
    send("POST", "/nodes", {**cyclic, "id": "hidden-check", "path": "/task/delivery/hidden-check/"},
         actor=2, expect=404)
    send("GET", "/nodes/hidden-check", expect=404)

    replay = {"id": "replay", "title": "Replay", "path": "/task/delivery/replay/",
              "depends_on": ["new-gate"]}
    route = "/projects/append/nodes"
    payload = json.dumps(replay).encode()
    token = authorize(signer, origin, "POST", route, payload)
    request(origin, signer, "POST", route, payload, status=404, token=token)
    send("POST", "/nodes", {"id": "new-gate", "title": "New gate", "path": "/task/new-gate/"}, expect=201)
    request(origin, signer, "POST", route, payload, status=201, token=token)
    for index in range(100):
        send("POST", "/nodes", {"id": f"gate-{index}", "title": f"Gate {index}",
                                "path": f"/task/gate-{index}/"}, expect=201)
    draft = {"id": "child", "title": "Child", "path": "/task/delivery/child/"}
    send("POST", "/nodes", {**draft, "depends_on": ["gate-0", "missing"]}, expect=404)
    send("GET", "/nodes/child", expect=404)
    send("POST", "/nodes", {**draft, "depends_on": ["gate-0", "gate-0"]}, expect=400)
    send("POST", "/nodes", {**draft, "depends_on": ["child"]}, expect=400)
    send("POST", "/nodes", {**draft, "depends_on": ["gate-0"] * 101}, expect=400)
    send("POST", "/nodes", {**draft, "path": "/task/child/", "depends_on": ["gate-0"]}, expect=400)
    started = perf_counter()
    send("POST", "/nodes", {**draft, "depends_on": [f"gate-{index}" for index in range(100)]}, expect=201)
    elapsed = perf_counter() - started
    query = {"task": "child", "depth": 1}
    producers = set()
    while True:
        page = send("POST", "/graph/dependencies", query)
        producers.update(row["producer"]["id"] for row in page["rows"])
        if not page["next_cursor"]:
            break
        query["cursor"] = page["next_cursor"]
    assert producers == {f"gate-{index}" for index in range(100)}, producers
    send("POST", "/tasks/child/claim", {"lease_seconds": 120}, expect=409)
    gate = send("POST", "/tasks/new-gate/claim", {"lease_seconds": 120})
    send("POST", "/tasks/new-gate/complete", {"token": gate["token"]})
    send("POST", "/tasks/replay/claim", {"lease_seconds": 120}, expect=409)
    send("POST", "/phases/delivery/accept", {"tasks": ["replay"]})
    send("POST", "/tasks/replay/claim", {"lease_seconds": 120})
    print(f"100 dependencies in one signed append: {elapsed * 1000:.1f} ms")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--workerd", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory() as state:
        host = worker if args.workerd else native
        with host(Path(state)) as origin:
            exercise(origin, build_signer())
