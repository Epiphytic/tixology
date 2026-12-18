"""Exercise signed command transitions on disposable hosts with isolated CLI sessions."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from hashlib import sha256
import json
import os
import shutil
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time

from managed_stream import PATH as EVENTS, sign
from managed_stream import OPERATOR, ONTOLOGY, PROJECT, TASK, native, signed, suite_worker
from signing import build_signer

BASE = f"{PROJECT}/tasks/{TASK}"
PATH = BASE + "/managed-commands"


def private_cli(root, cli):
    # Cargo can emit group-writable hardlinks under umask 0002. Model a
    # private installation without changing any shared build artifact.
    installed = root / "fixture-cli"
    shutil.copyfile(cli, installed)
    installed.chmod(0o700)
    return installed


def install_helper(root, binary):
    installed = root / binary.name
    shutil.copyfile(binary, installed)
    installed.chmod(0o700)
    return installed


def session(root, origin, harness, role, command, audit=lambda *_: None):
    result = subprocess.run(
        [harness, "--exact", "session::tests::isolated_exact_claim_session", "--quiet", "--nocapture"],
        timeout=30, cwd=root, capture_output=True, env={
            "PATH": os.environ["PATH"], "HOME": str(root),
            "XDG_CONFIG_HOME": str(root), "XDG_STATE_HOME": str(root),
            "TIX_TEST_SESSION_COMMAND": json.dumps(command),
            "TIX_TEST_SESSION_KEY": "4" if role == "target" else "1",
            "TIXOLOGY_PROFILE": role, "TIXOLOGY_ORIGIN": origin,
            "TIXOLOGY_PROJECT": "stream-test", "TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE": "1",
        },
    )
    audit(result.stdout, result.stderr)
    assert not result.returncode, (role, command[1], result.returncode)
    return json.loads(result.stdout.removeprefix(b"\nrunning 1 test\n"))


def reconcile(root, origin, signer, api, cli, harness):
    router = install_helper(root, build_binary("agent-router-cli", "tix-agent-router"))
    state = root / "inbox"
    context = root / "context"
    policy = root / "route"
    selector = dict(role="worker", project="stream-test", task=TASK, lifecycle="ready",
                    supervisor=None, workflow=None)
    pin = dict(project="stream-test", task=TASK, publisher=OPERATOR, reader=ONTOLOGY,
               generation=1, selector=selector)
    for path, content in [(context, selector), (policy, dict(origin=origin, profile="target",
                                                          tix=str(cli), pin=pin))]:
        with path.open("x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(content, stream)
    local = [router, "--state", state]
    subprocess.run([*local, "init", "--policy", policy], check=True, stdout=subprocess.DEVNULL,
                   timeout=10)
    command = [str(cli), "agent", "reconcile", "--state", str(state), "--context", str(context)]

    def poll():
        row = session(root, origin, harness, "target", command)
        assert row["action"] == "reconcile" and row["outcome"] == "ok"
        return row["result"]

    for i, kind in enumerate(("command", "response", "review"), 1):
        api("POST", EVENTS, sign(signer, "event", sequence=i, operation_key=f"event-{i}",
                                  expires_at=int(time()*1000)+120000,
                                  reference=dict(kind=kind, id=f"work-{i}")))
        if i == 1:
            assert poll()["result"] == "synced"
    # Two records arrived while disconnected. New sessions reuse the durable cursor.
    assert poll()["result"] == "synced" and poll()["result"] == "idle"
    pending = json.loads(subprocess.check_output([*local, "pending"], timeout=5))
    # A response advances the cursor without adding work to the inbox.
    assert [(item["sequence"], item["reference"]["id"]) for item in pending] == [
        (1, "work-1"), (3, "work-3")]

    assert json.loads(subprocess.check_output([*local, "status"], timeout=5))["sequence"] == 3


def clients(root, origin, cli, binary, harness, pin, audit=lambda *_: None):
    def private(name, text):
        path = root / name
        with path.open("x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(text)
        return str(path)

    payload = '{"package":"demo"}'
    digest = sha256(payload.encode()).hexdigest()
    data = private("payload", payload)
    note = private("note", "fixture result")
    policy = dict(pin, origin=origin, tix=str(cli), project="stream-test", task=TASK)
    for role in ("issuer", "target"):
        private(role, json.dumps(dict(policy, actor=role, profile=role)))

    def invoke(role, *args):
        command = [str(binary), "--policy", str(root / role), *map(str, args)]
        bridge = role == "issuer" and args[0] in ("send", "follow", "result") and "--follow" not in args
        if bridge:
            command = [str(cli), "agent", args[0], "--policy", str(root / role), *map(str, args[1:])]
        row = session(root, origin, harness, role, command, audit)
        if bridge:
            assert row["schema"] == "tix.agent.v1" and row["action"] == args[0]
            assert row["outcome"] == "ok" and row["exit_code"] == 0
            return row["result"]
        return row

    return invoke, data, note, payload, digest


def exercise(root, origin, signer, cli, binary, harness):
    cli = private_cli(root, cli)
    binary = install_helper(root, binary)
    api = partial(signed, origin, signer)
    api("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expect=201)
    api("POST", PROJECT + "/nodes", {
        "id": TASK, "path": "/task/stream-task/", "title": TASK,
    }, expect=201)
    api("POST", PROJECT + "/grants", {
        "id": "worker", "parent_id": "root-task", "recipient": ONTOLOGY,
        "branch": "/task/stream-task/", "actions": ["read", "claim"], "delegable": False,
    }, expect=201)
    reconcile(root, origin, signer, api, cli, harness)
    lease = api("POST", BASE + "/claim", {"lease_seconds": 600}, actor=4)
    pin = dict(grant="build-1", issuer=OPERATOR, target=ONTOLOGY, command="build",
               audience="host-one", generation=lease["generation"])
    now = lambda: int(time() * 1000)
    expires = now() + 180000
    grant = dict(pin, expires_at=expires + 60000)
    api("POST", PATH + "/grants", grant, actor=4, expect=(403, 404))
    api("POST", PATH + "/grants", grant, expect=201)
    api("POST", PATH + "/grants", grant, expect=409)

    invoke, data, note, payload, digest = clients(root, origin, cli, binary, harness, pin)
    issue = partial(invoke, "issuer")
    worker = partial(invoke, "target")
    request = dict(pin, payload=payload, operation="async", expires_at=expires, digest=digest)
    for change in [dict(generation="a"*64), dict(audience="wrong"), dict(command="other"),
                   dict(payload="changed"), dict(target=OPERATOR), dict(expires_at=now()-1)]:
        api("POST", PATH, {**request, **change}, expect=(400, 403, 404, 409, 422))
    api("POST", PATH, request, actor=4, expect=(403, 404))
    send = ("--payload-file", data, "--expires-at", expires)
    start = monotonic()
    submitted = issue("send", "async", *send)
    assert submitted["state"] == "submitted" and submitted["digest"] == digest
    api("POST", PATH, request, expect=409)
    proof = dict(grant=pin["grant"], generation=pin["generation"], digest=digest, version=1)
    api("POST", PATH + "/async/accept", proof, expect=(403, 404))
    api("POST", PATH + "/async/accept", dict(proof, version=9), actor=4, expect=409)

    def step(action, row, *args):
        actor = issue if action == "cancel" else worker
        update = actor(action, row["operation"], "--version", row["version"],
                       "--digest", row["digest"], *args)
        assert update["version"] == row["version"] + 1
        return update

    def deliver(op, result):
        for _ in range(30):
            pending = worker("pending")
            records = pending if isinstance(pending, list) else pending["items"]
            item = next((r for r in records if r["operation"] == op), None)
            if item:
                break
            sleep(.1)
        assert item and item["payload"] == payload
        accepted = step("accept", item)
        running = step("run", accepted)
        assert running["state"] == "running"
        sleep(.3)
        return step("finish", running, "--outcome", result, "--result-file", note)

    with ThreadPoolExecutor(max_workers=1) as pool:
        follow = pool.submit(issue, "follow", "async")
        failure = deliver("async", "failed")
        assert failure == follow.result() == issue("result", "async")
        assert failure["state"] == "failed" and failure["result"] == "fixture result"
        sync = pool.submit(issue, "send", "sync", *send, "--follow")
        success = deliver("sync", "succeeded")
        assert success == sync.result() and success["state"] == "succeeded"
    elapsed = monotonic() - start
    assert step("cancel", issue("send", "stop", *send))["state"] == "cancelled"
    assert step("reject", issue("send", "deny", *send), "--result-file", note)["state"] == "rejected"
    running = step("run", step("accept", issue("send", "lost", *send)))
    cancelling = step("cancel", running)
    assert cancelling["state"] == "cancel_requested"
    assert step("unknown", cancelling, "--result-file", note)["state"] == "outcome_unknown"
    api("POST", PATH, dict(request, operation="short", expires_at=now()+1500), expect=201)
    sleep(2.6)
    assert api("GET", PATH + "/short")["state"] == "expired"
    step("accept", issue("send", "revoked", *send))
    full = "x" * 2048
    burst = dict(request, payload=full, digest=sha256(full.encode()).hexdigest())
    started = monotonic()
    for i in range(31):
        api("POST", PATH, dict(burst, operation=f"queued-{i}"), expect=201)
    api("POST", PATH, dict(burst, operation="overflow"), expect=429)
    backlog = worker("pending")
    records = backlog if isinstance(backlog, list) else backlog["items"]
    assert len(records) == 32 and len({item["operation"] for item in records}) == 32
    print(f"Queued 31 full payloads, refused the 33rd active operation and read 32 in {monotonic()-started:.3f}s")
    api("POST", PATH + "/grants/build-1/revoke", {})
    api("POST", PATH + "/revoked/run", dict(proof, version=2), actor=4, expect=404)
    api("GET", PATH + "/async", expect=404)
    assert api("GET", PATH, actor=4)["items"] == []
    print(f"Sync and async delivery with delayed success and failure in {elapsed:.3f}s. "
          "Cancellation, rejection, unknown outcome, expiry and revocation verified.")


def build_binary(crate, name, test=False):
    flags = ["test", "--no-run"] if test else ["build"]
    output = subprocess.check_output([
        "cargo", *flags, "--locked", "--manifest-path", f"crates/{crate}/Cargo.toml",
        "--bin", name, "--message-format=json-render-diagnostics",
    ])
    artifacts = map(json.loads, output.splitlines())
    binary, = [Path(row["executable"]) for row in artifacts
               if row.get("executable") and row["target"]["name"] == name]
    return binary.resolve(strict=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=["sqlite", "workerd"])
    args = parser.parse_args()
    cli = build_binary("cli", "tixology")
    binary = build_binary("agent-command-cli", "tix-agent-command")
    harness = build_binary("cli", "tixology", test=True)
    host = native if args.host == "sqlite" else suite_worker()
    home = Path("/root") if os.geteuid() == 0 and Path("/root").is_dir() else Path.home()
    with TemporaryDirectory(prefix="commands-", dir=home) as directory:
        root = Path(directory).resolve()
        with host(root / "server") as origin:
            exercise(root, origin, build_signer(), cli, binary, harness)
