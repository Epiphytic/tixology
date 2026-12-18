"""Check signed managed stream delivery against disposable local hosts."""

import argparse
from functools import partial
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, time
from urllib.parse import urlencode

from websockets.sync.client import connect
from websockets.exceptions import ConnectionClosed

from run import native, suite_worker
from signing import OPERATOR, SECRET, authorize, build_signer
from workflow_rework_profile import ONTOLOGY, signed

PROJECT = "/projects/stream-test"
TASK = "stream-task"
PATH = f"{PROJECT}/tasks/{TASK}/managed-events"
SCOPE = dict(version=1, project="stream-test", task=TASK, publisher=OPERATOR, generation=1)
KINDS = "eligible_work ticket_edit suggestion review comment workflow command response error".split()
SELECTOR = urlencode(dict(publisher=OPERATOR, generation=1))


def sign(signer, command, **fields):
    return json.loads(subprocess.check_output(
        [signer, "sign-managed-" + command],
        input=json.dumps({**SCOPE, **fields}).encode(),
        env={**os.environ, "TIXOLOGY_SECRET_KEY": SECRET},
    ))


def watch(origin, signer):
    target = PATH + "/watch?" + SELECTOR
    auth = authorize(signer, origin, "GET", target, None, f"{4:064x}")
    return connect(origin.replace("http://", "ws://") + target,
                   additional_headers={"Authorization": auth}, proxy=None, close_timeout=2)


def exercise(host, state, signer):
    with host(state, crash_on_exit=True) as origin:
        api = partial(signed, origin, signer)
        api("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expect=201)
        api("POST", PROJECT + "/nodes", {
            "id": TASK, "path": "/task/stream-task/", "title": TASK,
        }, expect=201)
        api("POST", PROJECT + "/grants", {
            "id": "reader", "parent_id": "root-task", "recipient": ONTOLOGY,
            "branch": "/task/stream-task/", "actions": ["read"], "delegable": False,
        }, expect=201)
        api("POST", PATH, {"body": "untyped"}, expect=400)

        replay = PATH + "?" + SELECTOR
        events = [sign(signer, "event", sequence=i, operation_key=f"op-{i}",
                       expires_at=int(time() * 1000) + 300000,
                       reference=dict(kind=kind, id=f"work-{i}"))
                  for i, kind in enumerate(KINDS, 1)]
        other = sign(signer, "event", project="other", sequence=1, operation_key="other",
                     expires_at=int(time() * 1000) + 300000, reference=dict(kind="review", id="r"))
        api("POST", PATH, other, expect=404)
        api("POST", PATH, events[1], expect=409)
        with watch(origin, signer) as ws:
            initial = api("GET", replay, actor=4)
            assert initial["events"] == []
            assert not api("POST", PATH, events[0])["duplicate"]
            assert json.loads(ws.recv(timeout=5)) == {"type": "wake"}
        assert api("POST", PATH, events[0])["duplicate"]
        first = api("GET", replay + "&limit=1", actor=4)
        assert first["events"] == events[:1]
        after = replay + "&after=" + first["cursor"]
        api("GET", after, expect=400)
        api("GET", replay + "&limit=65", actor=4, expect=400)
        started = monotonic()
        for event in events[1:-1]:
            receipt = api("POST", PATH, event)
        print(f"Disconnected writes including request signing: 7 in {monotonic() - started:.3f}s")

    with host(state) as origin:
        api = partial(signed, origin, signer)
        with watch(origin, signer) as ws:
            caught = []
            cursor = first["cursor"]
            for _ in range(4):
                page = api("GET", replay + "&limit=2&after=" + cursor, actor=4)
                caught.extend(page["events"])
                cursor = page["cursor"]
            assert caught == events[1:-1] and not page["more"]
            api("POST", PATH, events[-1])
            assert json.loads(ws.recv(timeout=5)) == {"type": "wake"}
        checkpoint = sign(signer, "checkpoint", sequence=8, head_digest=receipt["digest"],
                          references=[event["record"]["reference"] for event in events[:-1]])
        api("POST", PATH + "/checkpoint", checkpoint)
        gap = api("GET", after, actor=4)
        assert gap["type"] == "resync_required" and gap["more"] and not gap["events"]
        assert gap["checkpoint"] == checkpoint
        tail = api("GET", replay + "&after=" + gap["cursor"], actor=4)
        assert tail["events"] == events[-1:] and not tail["more"]
        with watch(origin, signer) as ws:
            api("POST", PROJECT + "/grants/reader/revoke")
            try:
                raise AssertionError(ws.recv(timeout=5))
            except ConnectionClosed as exc:
                assert exc.rcvd and exc.rcvd.code == 4003, exc
        api("GET", replay, actor=4, expect=404)
        print("Replay, checkpoint recovery, reconnect and live revocation passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=["sqlite", "workerd"])
    args = parser.parse_args()
    with TemporaryDirectory(prefix="managed-stream-") as directory:
        exercise(native if args.host == "sqlite" else suite_worker(), Path(directory), build_signer())
