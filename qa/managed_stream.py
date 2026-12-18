"""Check signed managed stream delivery against disposable local hosts."""

import argparse
from base64 import b64encode
from contextlib import ExitStack, contextmanager
from functools import partial
import json
import os
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, time
from urllib.parse import urlencode, urlsplit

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


@contextmanager
def watch(origin, signer, expect=101, *, actor=4, selector=SELECTOR):
    target = PATH + "/watch?" + selector
    auth = authorize(signer, origin, "GET", target, None, f"{actor:064x}")
    dest = urlsplit(origin)
    key = b64encode(os.urandom(16)).decode("ascii")
    with socket.create_connection((dest.hostname, dest.port), timeout=5) as sock:
        sock.sendall((
            f"GET {target} HTTP/1.1\r\nHost: {dest.netloc}\r\n"
            f"Authorization: {auth}\r\nConnection: Upgrade\r\n"
            "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
            f"Sec-WebSocket-Key: {key}\r\n\r\n"
        ).encode("ascii"))
        with sock.makefile("rb") as stream:
            status = stream.readline()
            assert int(status.split()[1]) == expect, status
            for line in stream:
                if line == b"\r\n":
                    break
            else:
                raise AssertionError("Incomplete WebSocket response")
            yield stream


def frame(stream):
    # Managed sockets only send small, unfragmented text and close frames.
    opcode, size = stream.read(2)
    assert opcode in (0x81, 0x88) and size <= 125
    data = stream.read(size)
    assert len(data) == size
    if opcode == 0x88:
        assert size >= 2
        return int.from_bytes(data[:2], "big")
    return json.loads(data)


def exercise(host, state, signer, check_capacity):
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
            assert frame(ws) == {"type": "wake"}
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
            assert frame(ws) == {"type": "wake"}
        checkpoint = sign(signer, "checkpoint", sequence=8, head_digest=receipt["digest"],
                          references=[event["record"]["reference"] for event in events[:-1]])
        api("POST", PATH + "/checkpoint", checkpoint)
        gap = api("GET", after, actor=4)
        assert gap["type"] == "resync_required" and gap["more"] and not gap["events"]
        assert gap["checkpoint"] == checkpoint
        tail = api("GET", replay + "&after=" + gap["cursor"], actor=4)
        assert tail["events"] == events[-1:] and not tail["more"]
        pointer = PATH + "/head?publisher=" + OPERATOR
        assert api("GET", pointer, actor=4)["generation"] == 1
        retire = {"publisher": OPERATOR, "generation": 1}
        api("POST", PATH + "/retire", retire, expect=409)
        last = api("POST", PATH, events[-1])
        complete = sign(signer, "checkpoint", sequence=9, head_digest=last["digest"],
                        references=[event["record"]["reference"] for event in events])
        api("POST", PATH + "/checkpoint", complete)
        if check_capacity:
            with ExitStack() as stack:
                sockets = [stack.enter_context(watch(origin, signer)) for _ in range(64)]
                stack.enter_context(watch(origin, signer, expect=429))
                api("POST", PROJECT + "/grants/reader/revoke")
                for ws in sockets:
                    assert frame(ws) == 4003
        else:
            with watch(origin, signer) as ws:
                api("POST", PROJECT + "/grants/reader/revoke")
                assert frame(ws) == 4003
        api("GET", replay, actor=4, expect=404)
        api("GET", pointer, actor=4, expect=404)
        api("POST", PATH + "/retire", retire)
        retired = api("GET", pointer)
        assert retired["prior_checkpoint"] == complete
        assert retired["retired"] and retired["generation"] == 2 and retired["head"] == 0
        api("POST", PATH, events[0], expect=409)
        second = sign(signer, "event", generation=2, sequence=1, operation_key="next",
                      expires_at=int(time() * 1000) + 300000, reference=dict(kind="comment", id="n"))
        next_selector = SELECTOR.replace("generation=1", "generation=2")
        assert not api("GET", PATH + "?" + next_selector)["events"]
        with watch(origin, signer, actor=1, selector=next_selector) as ws:
            api("POST", PATH, second)
            assert frame(ws) == {"type": "wake"}
        current = api("GET", pointer)
        assert current["prior_checkpoint"] == complete
        assert not current["retired"] and current["generation"] == 2 and current["head"] == 1
        api("GET", replay, expect=404)
        assert api("GET", replay.replace("generation=1", "generation=2"))["events"] == [second]
        print("Replay, checkpoint recovery, reconnect and live revocation passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=["sqlite", "workerd"])
    args = parser.parse_args()
    with TemporaryDirectory(prefix="managed-stream-") as directory:
        exercise(native if args.host == "sqlite" else suite_worker(), Path(directory),
                 build_signer(), args.host == "workerd")
