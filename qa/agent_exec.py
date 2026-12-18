"""Opt-in qualification in a disposable Linux VM with a private rootless Podman store."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from hashlib import sha256
import json
import os
from pathlib import Path
import selectors
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time
import uuid

from managed_commands import BASE, OPERATOR, ONTOLOGY, PATH, PROJECT, TASK, build_binary, private_cli
from managed_stream import native, signed
from signing import build_signer


def milliseconds():
    return int(time() * 1000)


def containers():
    return subprocess.check_output(["podman", "ps", "--all", "--quiet", "--no-trunc"]).splitlines()


def run_crash(executor, definition, state):
    payload = '{"choice":"wait"}'
    request = dict(command="probe", operation=uuid.uuid4().hex,
                   digest=sha256(payload.encode()).hexdigest(), payload=payload)
    command = [executor, "--definition", definition, "--state", state]
    frame = json.dumps(request).encode() + b"\n"
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, bufsize=0) as child:
        try:
            child.stdin.write(frame)
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                for phase in ("reserved", "created", "running"):
                    assert selector.select(timeout=30), phase
                    line = child.stdout.readline()
                    assert line, child.stderr.read()
                    assert json.loads(line)["phase"] == phase, line
            sleep(.6)
            assert len(containers()) == 1
        finally:
            child.kill()
            child.wait(timeout=10)
    result = subprocess.run([*command, "--recover"], input=frame, capture_output=True, timeout=90)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout.splitlines()[-1])["outcome"] != "succeeded"
    assert not containers()
    replay = subprocess.run(command, input=frame, capture_output=True, timeout=25)
    assert b'"running"' not in replay.stdout and not containers()
    print("Recovered a killed executor and refused replay")


def exercise(root, origin, executor, definition, cli, binary, harness):
    state = root / "state"
    state.mkdir(mode=0o700)
    api = partial(signed, origin, build_signer())
    api("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expect=201)
    api("POST", PROJECT + "/nodes", {
        "id": TASK, "path": "/task/stream-task/", "title": TASK,
    }, expect=201)
    api("POST", PROJECT + "/grants", {
        "id": "worker", "parent_id": "root-task", "recipient": ONTOLOGY,
        "branch": "/task/stream-task/", "actions": ["read", "claim"], "delegable": False,
    }, expect=201)
    lease = api("POST", BASE + "/claim", {"lease_seconds": 600}, actor=4)
    installed = private_cli(root, cli)
    for name in ("probe", "build"):
        pin = dict(grant=name, issuer=OPERATOR, target=ONTOLOGY, command=name,
                   audience="qa", generation=lease["generation"])
        api("POST", PATH + "/grants", dict(pin, expires_at=milliseconds()+300000), expect=201)
        policy = dict(pin, origin=origin, tix=str(installed), project="stream-test",
                      task=TASK, profile="qa", actor="target",
                      executor_definition_sha256=sha256(definition.read_bytes()).hexdigest())
        policy_path = root / name
        policy_path.touch(mode=0o600)
        policy_path.write_text(json.dumps(policy))

    def execute(command, operation, recover=False):
        args = [binary, "--policy", root / command, "execute", operation,
                "--executor", executor, "--state", state, "--definition", definition]
        if recover:
            args.append("--recover")
        return subprocess.run(
            [harness, "--exact", "session::tests::isolated_exact_claim_session", "--quiet", "--nocapture"],
            timeout=100, cwd=root, capture_output=True, env={
                "PATH": os.environ["PATH"], "HOME": str(root), "XDG_CONFIG_HOME": str(root),
                "XDG_STATE_HOME": str(root), "TIX_TEST_SESSION_COMMAND": json.dumps(list(map(str, args))),
                "TIX_TEST_SESSION_KEY": "4", "TIXOLOGY_PROFILE": "qa", "TIXOLOGY_ORIGIN": origin,
                "TIXOLOGY_PROJECT": "stream-test", "TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE": "1",
                "TIX_TEST_SENTINEL": "secret-marker",
            },
        )

    def run(command, choice, *, cancel=False):
        operation = uuid.uuid4().hex
        payload = json.dumps(dict(choice=choice))
        digest = sha256(payload.encode()).hexdigest()
        submit = dict(grant=command, issuer=OPERATOR, target=ONTOLOGY, command=command, audience="qa",
                      generation=lease["generation"], operation=operation, payload=payload,
                      digest=digest, expires_at=milliseconds()+90000)
        api("POST", PATH, submit, expect=201)
        record_path = PATH + "/" + operation
        start = monotonic()
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(execute, command, operation)
            if cancel:
                while not containers() and not future.done() and monotonic()-start < 15:
                    sleep(.1)
                sleep(.5)
                assert containers(), future.result().stderr
                current = api("GET", record_path)
                assert current["state"] == "running"
                api("POST", record_path + "/cancel", dict(grant=command, generation=lease["generation"],
                                                         digest=digest, version=current["version"]))
            completed = future.result()
        elapsed = monotonic()-start
        record = api("GET", record_path)
        combined = completed.stdout + completed.stderr + str(record["result"]).encode()
        assert b"private-log-marker" not in combined and b"secret-marker" not in combined
        assert not containers()
        print(command, choice, "cancel" if cancel else "", record["state"], f"{elapsed:.3f}s",
              completed.stderr.decode()[:300], flush=True)
        if choice in ("compile", "test"):
            assert completed.returncode == 0 and record["state"] == "succeeded", record
            assert b"running" in completed.stderr
            assert execute(command, operation).returncode != 0 and not containers()
        elif ";" in choice:
            assert record["state"] == "rejected", record
            assert b"running" not in completed.stderr
        else:
            assert record["state"] in ("outcome_unknown", "failed"), record
            if cancel:
                assert elapsed < 12
            if choice == "flood":
                summaries = [json.loads(p.read_text()) for p in state.glob("tix-exec-*.json")]
                row, = [r for r in summaries if r["digest"] == digest]
                assert row["capture"]["stdout_truncated"]
                assert row["capture"]["stdout_bytes"] > 65536
                assert "private-log-marker" not in str(row)
                cleanup = execute(command, operation, recover=True)
                assert cleanup.returncode == 0, cleanup.stderr
                assert b"running" not in cleanup.stderr and not containers()
                assert api("GET", record_path) == record

    run("build", "compile")
    run("probe", "test")
    run("probe", "test;id")
    run("probe", "flood")
    run("probe", "wait", cancel=True)
    run("probe", "wait")
    run_crash(executor, definition, state)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executor", type=Path)
    parser.add_argument("definition", type=Path)
    args = parser.parse_args()
    if os.geteuid() == 0 or containers():
        parser.error("requires a non-root account with no existing containers")
    cli = build_binary("cli", "tixology")
    binary = build_binary("agent-command-cli", "tix-agent-command")
    harness = build_binary("cli", "tixology", test=True)
    with TemporaryDirectory(dir=Path.home()) as directory:
        root = Path(directory).resolve()
        with native(root / "server") as origin:
            exercise(root, origin, args.executor, args.definition, cli, binary, harness)
