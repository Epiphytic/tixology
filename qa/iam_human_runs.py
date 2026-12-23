"""Verify signed local coding run control on both deployment hosts."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
import signal
import sys
import subprocess
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, perf_counter, sleep

from playwright.sync_api import sync_playwright

from iam_agent_sessions import SESSION, exercise
from iam_browser import principal, signature
from iam_passkeys import local_origin
from run import native, suite_worker
from signing import build_signer

RUNS = "/v1/deployment/agent-runs"


def exercise_runs(send, session, origin, signer, open_session, cli=None, profile=False, faults=None, failures=None):
    initial = {"session": session, "project": "work", "request": "first", "listener": "local"}
    def signed_http(verb, data, actor):
        path = RUNS + "/" + verb
        raw = json.dumps(data, separators=(",", ":")).encode()
        credential = signature(signer, origin, "POST", path, raw, actor)
        try:
            with urlopen(Request(origin + path, data=raw, headers={"Authorization":credential,
                         "Content-Type":"application/json"}), timeout=10) as response:
                return response.status, json.load(response)
        except HTTPError as error:
            with error:
                return error.code, json.load(error)

    with ThreadPoolExecutor(max_workers=8) as pool:
        starts = list(pool.map(lambda _: signed_http("reserve", initial, 22), range(16)))
    assert all(start == starts[0] for start in starts) and starts[0][0] == 200, starts
    first = starts[0][1]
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
    if profile:
        start = perf_counter()
        for _ in range(30):
            send("POST", RUNS + "/guard", control, actor=22)
        print(f"30 signed lease rechecks: {perf_counter() - start:.3f}s", flush=True)
    recovered = send("POST", RUNS + "/recover", control, actor=22)
    assert (recovered["state"], recovered["epoch"]) == ("held", first["epoch"] + 1)
    assert recovered["outcome"] == "uncertain"
    send("POST", RUNS + "/guard", control, actor=22, status=409)
    send("POST", RUNS + "/result", {**control, "outcome":"succeeded"}, actor=22, status=409)
    held = {**control, "binding":{**binding, "epoch":recovered["epoch"]}}
    assert send("POST", RUNS + "/retire", held, actor=22)["state"] == "cancelled"
    assert send("POST", RUNS + "/status", held, actor=22)["state"] == "cancelled"
    assert send("POST", RUNS + "/reserve", initial, actor=22)["state"] == "cancelled"

    def start(actor, label, lifetime=None):
        scoped = open_session(actor, {"work":["/task/allowed/"]}, lifetime=lifetime)
        request = {**initial, "session":scoped, "request":label}
        send("POST", RUNS + "/reserve", {**request, "write":True}, actor=actor, status=403)
        run = send("POST", RUNS + "/reserve", request, actor=actor)
        ref = {key:run[key] for key in ("run", "epoch", "session", "project")}
        control = {"binding":ref, "listener":"local", "request":label}
        assert send("POST", RUNS + "/dispatch", control, actor=actor)["state"] == "running"
        return scoped, control

    scoped, running = start(30, "revoked")
    send("POST", SESSION + "/cancel", {"session":scoped}, actor=2)
    send("POST", RUNS + "/guard", running, actor=30, status=403)
    send("POST", RUNS + "/reserve", {**initial, "request":"blocked-until-cleanup"}, actor=22, status=409)
    retired = send("POST", RUNS + "/retire", running, actor=30)
    assert (retired["state"], retired["outcome"]) == ("cancelled", "uncertain")

    _, expiring = start(31, "expires", lifetime=4)
    sleep(4.1)
    send("POST", RUNS + "/guard", expiring, actor=31, status=403)
    retired = send("POST", RUNS + "/retire", expiring, actor=31)
    assert (retired["state"], retired["outcome"]) == ("cancelled", "uncertain")

    if cli:
        exercise_listener(cli, send, signer, origin, faults, failures)


def exercise_listener(cli, send, signer, origin, faults, failures):
    with TemporaryDirectory() as temp:
        temp = Path(temp).resolve()
        root = temp / "local"
        engine = temp / "engine"
        engine.write_text("""#!/bin/sh
set -eu
IFS= read -r protected || :
exposed=
IFS= read -r exposed < "$protected" 2>/dev/null || :
if [ -n "${TIXOLOGY_SECRET_KEY:-}$exposed" ]; then exit 19; fi
printf 'isolated coding result\n' > new.txt
IFS= read -r edited < new.txt
if IFS= read -r line; then
    if [ "$line" = "wait-to-exit" ]; then
        until [ "$SECONDS" -ge 3 ]; do :; done
    fi
    printf '%s\\n' "$line"
else
    printf '%s\\n' "$edited"
fi
""")
        engine.chmod(0o700)
        prefix = [str(cli), "--origin", origin, "human-listener", "--root", str(root)]

        def invoke(*args, parse=True):
            result = subprocess.run([*prefix,*map(str,args)], capture_output=True, text=True, timeout=40)
            assert result.returncode == 0, (args, result.stderr)
            return json.loads(result.stdout) if parse else result.stdout.strip()

        invoke("init", "--engine", engine, "--enable-autostart", parse=False)
        assert invoke("status")["ready"] is False
        assert not (root / "control.sock").exists()
        draft = invoke("prepare", "--human", principal(signer, origin, 2),
                       "--agent", "assistant", "--scope", "work", "/task/allowed/", "--write")
        worker = draft["worker"]
        review = send("POST", SESSION + "/review", draft, actor=2)
        manifest = temp / "manifest.json"
        manifest.write_text(review["manifest"])
        proof = invoke("proof", manifest, parse=False)
        signed = send("POST", SESSION + "/open", {"review":review["review"],"worker_proof":proof}, actor=2)
        payload = temp / "request.txt"
        payload.write_text(str(root / "keys" / worker / "key") + "\n")
        control = ("run","--worker",worker,"--session",signed["session"],
                   "--project","work","--request","isolated","--input",payload)
        try:
            faults.add(RUNS + "/result")
            response = invoke(*control)
            assert not faults
            assert response["outcome"] == "succeeded", response
            assert response["output"] == "isolated coding result\n"
            assert invoke(*control) == response
            long_value = "\\" * 16000
            payload.write_text(str(root / "keys" / worker / "key") + "\n" + long_value + "\n")
            altered = subprocess.run([*prefix, *map(str, control)], capture_output=True, timeout=10)
            assert altered.returncode != 0
            # Build the different request by replacing the request ID in place.
            larger = tuple("large-output" if flag == "isolated" else flag for flag in control)
            output = invoke(*larger)
            assert output["output"] == long_value + "\n"
            assert invoke(*larger) == output
            lost_dispatch = tuple("lost-dispatch" if flag == "isolated" else flag for flag in control)
            faults.add(RUNS + "/dispatch")
            failed = subprocess.run([*prefix, *map(str, lost_dispatch)], capture_output=True, timeout=10)
            assert failed.returncode != 0 and not faults
            retried = invoke(*lost_dispatch)
            assert (retried["state"], retried["outcome"]) == ("cancelled", "uncertain")
            assert not (root / "runs" / worker / "work" / "lost-dispatch" / "supervisor-intent").exists()
            alternate = temp / "alternate.txt"
            alternate.write_text(str(root / "keys" / worker / "key") + "\nalternate\n")
            same_id = tuple("racing-input" if flag == "isolated" else flag for flag in control)
            with ThreadPoolExecutor(max_workers=2) as pool:
                race = list(pool.map(lambda arg: subprocess.run([*prefix, *map(str, arg)],
                    capture_output=True, timeout=10), (same_id, (*same_id[:-1], alternate))))
            assert sorted(result.returncode == 0 for result in race) == [False, True], race
            if sys.platform == "darwin":
                payload.write_text(str(root / "keys" / worker / "key") + "\nwait-to-exit\n")
                interrupted = tuple("interrupted" if flag == "isolated" else flag for flag in control)
                spool = root / "runs" / worker / "work" / "interrupted"
                failures.update({RUNS + "/dispatch", RUNS + "/retire"})
                queued = subprocess.run([*prefix, *map(str, interrupted)], capture_output=True, timeout=10)
                assert queued.returncode != 0 and not failures
                assert not (spool / "supervisor-stopped").exists()
                with subprocess.Popen([*prefix, *map(str, interrupted)],
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE) as running:
                    recorded = spool / "sandbox-process.json"
                    until = monotonic() + 4
                    while not recorded.exists() and monotonic() < until:
                        sleep(0.01)
                    lease = json.loads(recorded.read_bytes())
                    supervisor = int(subprocess.check_output(["ps", "-o", "ppid=", "-p", str(lease["leader"])]))
                    assert supervisor > 1
                    os.kill(supervisor, signal.SIGKILL)
                    running.communicate(timeout=10)
                assert (spool / "workspace").is_dir()
                cancelled = invoke("cancel", "--worker", worker, "--project", "work", "--request", "interrupted")
                assert cancelled["outcome"] == "uncertain"
                until = monotonic() + 12
                while (spool / "workspace").exists() and monotonic() < until:
                    sleep(0.05)
                assert not (spool / "workspace").exists()
                settled = invoke(*interrupted)
                assert (settled["state"], settled["outcome"]) == ("cancelled", "uncertain")
            assert invoke("status")["ready"] is True
            assert not (root / "runs" / worker / "work" / "isolated" / "workspace").exists()
        finally:
            if (root / "control.sock").exists():
                invoke("drain")
                until = monotonic() + 5
                while (root / "control.sock").exists() and monotonic() < until:
                    sleep(0.025)
                assert not (root / "control.sock").exists()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", required=True, choices=["sqlite", "workerd"])
    parser.add_argument("--native", type=Path)
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--profile", action="store_true")
    args = parser.parse_args()
    host = partial(native, executable=args.native) if args.host == "sqlite" else suite_worker()
    signer = build_signer()
    faults = set()
    failures = set()

    def fail_request(path):
        if path in failures:
            failures.remove(path)
            return True
        return False

    def drop_reply(path, status):
        if path in faults and status == 200:
            faults.remove(path)
            return True
        return False

    with sync_playwright() as pw, pw.chromium.launch(channel="chrome") as browser:
        with TemporaryDirectory() as temp, local_origin(host, Path(temp), with_listener=True, drop_reply=drop_reply, fail_request=fail_request) as (origin, listener):
            exercise(browser, origin, listener, signer, run_fixture=partial(exercise_runs, cli=args.cli, profile=args.profile, faults=faults, failures=failures))
