"""Signed model attachment boundary on local SQLite and workerd."""
import argparse
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import sync_playwright

from iam_agent_sessions import exercise
from iam_passkeys import local_origin
from run import native, suite_worker, worker
from signing import build_signer

CONVERSATIONS = "/v1/passkeys/conversations"
RUNS = "/v1/deployment/agent-runs"


def exercise_model(send, _session, _origin, _signer, open_session):
    session = open_session(36, {"work":["/task/allowed/"]}, "read-only")
    thread = CONVERSATIONS + "/attachment-model-fixture"
    send("POST", CONVERSATIONS + "/open", {"id":"attachment-model-fixture","agent":"assistant",
         "project":"work","scope":"/task/allowed/","retention_seconds":3600})
    send("POST", thread + "/messages", {"id":"prompt","text":"Read only after opt-in"})
    reserve = {"session":session,"project":"work","listener":"attachment-model-fixture",
               "request":"model","conversation":"attachment-model-fixture","message":"prompt"}
    run = send("POST", RUNS + "/reserve", reserve, actor=36)
    binding = {name:run[name] for name in ("run","epoch","session","project")}
    control = {"binding":binding,"request":"model","listener":"attachment-model-fixture"}
    delivery = {"binding":binding,"request":"model","message":"prompt"}
    model = thread + "/attachment-model"
    send("POST", RUNS + "/dispatch", control, actor=36)
    assert send("POST", model + "/list", delivery, actor=36) == {"attachments":[]}
    send("POST", model + "/list", delivery, actor=35, status=403)
    send("POST", model + "/read", {"attachment":"missing","delivery":delivery}, actor=36,status=404)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=["sqlite","workerd"], required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    args = parser.parse_args()
    host = partial(native, executable=args.native) if args.host == "sqlite" else (
        partial(worker, config=args.worker_config) if args.worker_config else suite_worker())
    signer = build_signer()
    with sync_playwright() as playwright, playwright.chromium.launch(channel="chrome") as browser:
        with TemporaryDirectory() as temp, local_origin(host, Path(temp), with_listener=True) as (origin, listener):
            exercise(browser,origin,listener,signer,run_fixture=exercise_model)
    print(f"{args.host}: signed model attachment boundary passed")
