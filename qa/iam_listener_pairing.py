"""Exercise the real outbound listener through signed SQLite and workerd hosts."""
import argparse
import base64
import hashlib
from functools import partial
import json
from pathlib import Path
import selectors
import signal
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import sync_playwright

from iam_agent_sessions import SESSION, exercise
from iam_passkeys import local_origin
from run import native, suite_worker, worker
from signing import build_signer
from iam_browser import principal, signature

PAIR = "/v1/passkeys/listener-pairings"
CONVERSATION = "/v1/passkeys/conversations"


def pair_fixture(send, _session, origin, _signer, _open, cli, profile, simulated):
    def synthetic_claim(actor, claim_after, status):
        code = "b" * 32
        key = principal(_signer, origin, actor)
        now = int(time())
        offer = {"claim_expires_at":now + claim_after,
                 "compare_digest":hashlib.sha256(code.encode()).hexdigest(),
                 "expires_at":now + 300,"pairing":key}
        raw = json.dumps(offer, separators=(",", ":"), sort_keys=True).encode()
        ticket = base64.urlsafe_b64encode(json.dumps(
            {"offer":offer,"proof":signature(_signer,origin,"POST",PAIR + "/ticket",raw,actor)},
            separators=(",", ":")).encode()).decode().rstrip("=")
        send("POST",PAIR + "/claim",{"pairing":key,"ticket":ticket,"code":code},status=status)
        return key

    synthetic_claim(35, -1, 410)
    synthetic_claim(36, 90, 403)

    with TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        engine = root / "adapter"
        engine.write_text("""#!/bin/sh
IFS= read -r prompt || test -n "$prompt" || exit 1
test "$prompt" = "paired prompt" || exit 2
printf '%s\\n' '{"text":"paired response"}'
""")
        engine.chmod(0o700)
        command = [str(cli.resolve()), "--origin", origin, "human-listener", "--root", str(root / "listener")]
        flags = ["--simulator-project","work"] if simulated else []
        subprocess.run([*command, "init", "--engine", str(engine), *flags], check=True, timeout=10)
        def listener_link(process):
            with selectors.DefaultSelector() as reader:
                reader.register(process.stdout, selectors.EVENT_READ)
                assert reader.select(timeout=8)
                link = urlsplit(process.stdout.readline().strip())
            assert link.path == "/v1/deployment/request"
            fragment = parse_qs(link.fragment)
            assert "code" not in fragment
            code = process.stderr.readline().strip().removeprefix("Listener comparison code: ")
            assert len(code) == 32
            return {"listener":fragment["listener"][0],"ticket":fragment["ticket"][0],"code":code}

        with subprocess.Popen([*command, "pair", "--print-url"], text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as denied:
            try:
                claim = listener_link(denied)
                pairing = claim.pop("listener")
                send("POST", PAIR + "/claim", {"pairing":pairing, **claim})
                send("POST", PAIR + "/intent", {"pairing":pairing,"agent":"assistant",
                    "mode":"read-write","projects":{"work":["/task/allowed/"]}})
                assert denied.wait(timeout=8) == 0, denied.stderr.read()
                assert send("POST", PAIR + "/status", {"pairing":pairing})["state"] == "stopped"
                assert not list((root / "listener" / "keys").iterdir())
                assert not list((root / "listener" / "runs").iterdir())
            finally:
                if denied.poll() is None:
                    denied.kill()
                    denied.wait(timeout=5)

        with subprocess.Popen([*command, "pair", "--print-url"], text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as process:
            try:
                fragment = listener_link(process)
                pairing, code, ticket = (fragment[k] for k in ("listener","code","ticket"))

                def call(verb, fields=None, status=200, actor=2):
                    return send("POST", PAIR + "/" + verb, {"pairing":pairing, **(fields or {})},
                                actor=actor, status=status)

                def until(predicate):
                    deadline = monotonic() + 12
                    while monotonic() < deadline:
                        outcome = predicate()
                        if outcome:
                            return outcome
                        sleep(0.12)
                    assert False, "pairing did not reach expected state"

                call("claim", {"code":"0" * 32,"ticket":ticket}, status=404)
                claimed = call("claim", {"code":code,"ticket":ticket})
                assert claimed["state"] == "paired" and claimed["simulator_project"] == ("work" if simulated else None)
                assert call("claim", {"code":code,"ticket":ticket})["state"] == "paired"
                call("status", actor=3, status=403)
                assert call("options", {"project":"work"})["agents"] == [{"id":"assistant","name":"Assistant"}]
                intent = {"agent":"assistant","mode":"read-only","projects":{"work":["/task/allowed/"]}}
                call("intent", {**intent,"placement":"cloud"}, status=403)
                selected = {"simulated":{"mode":simulated or "cold"}}
                call("intent", {**intent,"projects":{"second":["/task/allowed/"]},"placement":selected},status=403)
                if not simulated:
                    call("intent", {**intent,"placement":selected},status=403)
                intent["placement"] = selected if simulated else "local"
                if simulated:
                    until(lambda: call("status")["simulator_ready"]["cold"])
                accepted = call("intent", intent)
                assert accepted["state"] == "pending" and accepted["placement"] == intent["placement"]
                assert call("intent", intent)["state"] == "pending"
                if simulated:
                    process.send_signal(signal.SIGSTOP)
                    try:
                        until(lambda: not call("status")["simulator_ready"]["cold"])
                        assert call("intent", intent) == accepted
                        call("intent", {**intent,"placement":{"simulated":{"mode":"warm"}}}, status=409)
                    finally:
                        process.send_signal(signal.SIGCONT)
                def expected(state):
                    candidate = call("status")
                    return candidate if candidate["state"] == state else None
                offer = until(lambda: expected("review"))
                review = send("POST", SESSION + "/review", offer["manifest"])
                # Sign near the review deadline so the old worker proof itself remains fresh.
                sleep(50)
                assert call("confirm", {"review":review["review"]})["state"] == "review"
                assert call("confirm", {"review":review["review"]})["state"] == "review"
                ready = until(lambda: expected("ready"))
                retired_review, retired_proof = review["review"], ready["worker_proof"]
                sleep(11)
                stale = call("status")
                assert stale["state"] == "review" and stale["review_required"] and not stale.get("worker_proof")
                review = send("POST", SESSION + "/review", offer["manifest"])
                assert call("confirm", {"review":review["review"]})["state"] == "review"
                ready = until(lambda: expected("ready"))
                assert ready["placement"] == intent["placement"]
                send("POST", SESSION + "/open", {"review":retired_review,"worker_proof":retired_proof},status=403)
                send("POST", SESSION + "/open", {"review":review["review"],"worker_proof":retired_proof},status=403)
                opened = send("POST", SESSION + "/open", {"review":review["review"],"worker_proof":ready["worker_proof"]})
                session = opened["session"]
                assert call("status")["session"] == session
                send("POST", CONVERSATION + "/open",
                     {"id":"paired","agent":"assistant","project":"work","scope":"/task/allowed/","retention_seconds":3600})
                send("POST", CONVERSATION + "/paired/messages", {"id":"first","text":"paired prompt"})
                job = {"session":session,"project":"work","conversation":"paired","message":"first"}
                first = call("enqueue", job)
                assert call("enqueue", job)["request"] == first["request"]
                until(lambda: (call("status")["job"] or {}).get("state") == "done")
                if simulated:
                    assert (root / "listener" / "simulator" / "warm-owner").is_file()
                assert "paired response" in json.dumps(send("POST", CONVERSATION + "/paired/events", {"after":0}))
                if profile:
                    start = monotonic()
                    for _ in range(30):
                        call("status")
                    print(f"30 signed pairing status polls: {monotonic() - start:.3f}s", flush=True)
                assert call("stop")["state"] == "stopped"
                assert process.wait(timeout=8) == 0, process.stderr.read()
                assert not list((root / "listener" / "keys").iterdir())
                # The two completed pairs count toward the per-human unexpired
                # total even though neither can accept another job.
                for actor in range(150,164):
                    stopped = synthetic_claim(actor, 30, 200)
                    assert send("POST",PAIR + "/stop",{"pairing":stopped})["state"] == "stopped"
                synthetic_claim(164, 30, 409)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=["sqlite","workerd"], required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--profile", action="store_true")
    parser.add_argument("--simulated", choices=["cold"])
    args = parser.parse_args()
    host = partial(native, executable=args.native) if args.host == "sqlite" else (
        partial(worker, config=args.worker_config) if args.worker_config else suite_worker())
    signer = build_signer()
    with sync_playwright() as pw, pw.chromium.launch(channel="chrome") as browser:
        with TemporaryDirectory() as temp, local_origin(host, Path(temp), with_listener=True) as (origin, listener):
            exercise(browser, origin, listener, signer, run_fixture=partial(pair_fixture, cli=args.cli, profile=args.profile, simulated=args.simulated))
    print(f"{args.host}: outbound signed listener pairing passed")
