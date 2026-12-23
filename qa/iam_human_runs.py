"""Verify signed local coding run control on both deployment hosts."""
import argparse
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep

from playwright.sync_api import sync_playwright

from iam_agent_sessions import exercise
from iam_passkeys import local_origin
from run import native, suite_worker
from signing import build_signer

RUNS = "/v1/deployment/agent-runs"


def exercise_runs(send, session, _origin, _signer):
    initial = {"session": session, "project": "work", "request": "first", "listener": "local"}
    first = send("POST", RUNS + "/reserve", initial, actor=22)
    assert first["state"] == "queued"
    assert first == send("POST", RUNS + "/reserve", initial, actor=22)
    send("POST", RUNS + "/reserve", {**initial, "project":"hidden"}, actor=22, status=403)
    send("POST", RUNS + "/reserve", {**initial, "listener":"other"}, actor=22, status=409)
    send("POST", RUNS + "/reserve", initial, actor=21, status=403)
    binding = {key:first[key] for key in ("run", "epoch", "session", "project")}
    control = {"binding":binding, "listener":"local", "request":"first"}
    assert send("POST", RUNS + "/dispatch", control, actor=22)["state"] == "running"
    send("POST", RUNS + "/dispatch", control, actor=22, status=409)
    sleep(1.1)
    renewed = send("POST", RUNS + "/guard", control, actor=22)
    assert renewed["idle_until"] > first["idle_until"]
    assert renewed["idle_until"] <= renewed["expires_at"]
    assert renewed["writable"] is False
    recovered = send("POST", RUNS + "/recover", control, actor=22)
    assert (recovered["state"], recovered["epoch"]) == ("held", first["epoch"] + 1)
    assert recovered["outcome"] == "uncertain"
    send("POST", RUNS + "/guard", control, actor=22, status=409)
    send("POST", RUNS + "/result", {**control, "outcome":"succeeded"}, actor=22, status=409)
    held = {**control, "binding":{**binding, "epoch":recovered["epoch"]}}
    assert send("POST", RUNS + "/retire", held, actor=22)["state"] == "cancelled"
    assert send("POST", RUNS + "/status", held, actor=22)["state"] == "cancelled"
    assert send("POST", RUNS + "/reserve", initial, actor=22)["state"] == "cancelled"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", required=True, choices=["sqlite", "workerd"])
    parser.add_argument("--native", type=Path)
    args = parser.parse_args()
    host = partial(native, executable=args.native) if args.host == "sqlite" else suite_worker()
    signer = build_signer()
    with sync_playwright() as pw, pw.chromium.launch(channel="chrome") as browser:
        with TemporaryDirectory() as temp, local_origin(host, Path(temp), with_listener=True) as (origin, listener):
            exercise(browser, origin, listener, signer, run_fixture=exercise_runs)
