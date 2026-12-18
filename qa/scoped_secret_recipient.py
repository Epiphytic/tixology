"""Verify claim recipient custody against disposable SQLite and workerd hosts."""

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import socket
import subprocess
import sys
import tempfile
import time

from manifest_registry import public
from run import native, suite_worker
from signing import OPERATOR, build_signer
from slot2_exact_claim import signed

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"))
import managed_secrets


def private(path, text):
    path.write_text(text)
    path.chmod(0o600)
    return path


def finish(child):
    if child.poll() is None:
        child.terminate()
    try:
        return child.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        child.kill()
        return child.communicate(timeout=5)


def exercise(origin, signer, cli, broker, root):
    project = "scoped-recipient"
    worker = public(signer, 3)
    manager = public(signer, 2)
    names = ("build", "publish")

    def send(method, route, body=None, *, expect=200, actor=1):
        return signed(origin, signer, method, f"/projects/{project}{route}", body,
                      expect=expect, actor=actor)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    send("POST", "/grants", {"id": "worker", "parent_id": "root-task", "recipient": worker,
                             "branch": "/task/", "actions": ["read", "claim"]}, expect=201)
    send("PUT", "/secrets/authoring-policy", {
        "expected_revision": 0, "enabled": True, "references": {name: name for name in names},
        "defaults": {f"/task/{name}/": [name] for name in names},
    })
    leases = {}
    for name in (*names, "plain", "expiry"):
        path = "/task/build/expiry/" if name == "expiry" else f"/task/{name}/"
        send("POST", "/nodes", {"id": name, "path": path, "title": name}, expect=201)
        if name != "expiry":
            leases[name] = send("POST", f"/tasks/{name}/claim", {"lease_seconds": 120}, actor=3)

    workspace = root / "workspace"
    settings = root / "settings"
    workspace.mkdir(mode=0o700)
    settings.mkdir(mode=0o700)
    paths = {name: settings / f"out-{name}" for name in names}
    values = {name: secrets.token_hex(32) for name in names}
    tee = Path("/usr/bin/tee").resolve(strict=True)
    tee_hash = hashlib.sha256(tee.read_bytes()).hexdigest()
    policy_text = json.dumps({"version": 1, "consumers": {
        name: {"argv": [str(tee), str(paths[name])], "sha256": tee_hash,
               "timeout_seconds": 3, "prefetch": name == "build"} for name in names
    }})
    policy = private(settings / "consumers.json", policy_text)
    wrong = private(settings / "different.json", policy_text + "\n")
    checksum = hashlib.sha256(policy.read_bytes()).hexdigest()
    recipe_text = ['@prefix r: <urn:tixology:secret-recipe:> .']
    checkout = []
    fixture_inputs = set()
    for name in names:
        source = private(settings / f"{name}.json", json.dumps({"bundle": {"value": values[name]}}))
        fixture_inputs.add(source)
        recipe_text.append(f'<urn:fixture:{name}> r:reference "{name}" ; r:version "v1" ; '
                           f'r:recipient "{worker}" ; r:scopedRecipient "true" ; '
                           f'r:preemptive "{str(name == "build").lower()}" ; r:file "{source}" .')
        scope = {"scope_kind": "project", "scope_path": "", "reference": name}
        send("POST", "/secrets/designate", scope | {"manager": manager, "max_ttl": 60,
                                                   "purpose": name, "recipients": [worker]})
        checkout.append(scope | {"ttl": 60})
    recipes = private(settings / "recipes.ttl", "\n".join(recipe_text))
    checkouts = private(settings / "checkout.json", json.dumps(checkout))
    env = {"HOME": str(workspace), "PATH": os.environ["PATH"], "XDG_STATE_HOME": str(root / "manager-state"),
           "XDG_CONFIG_HOME": str(root / "worker-config"), "PYTHONDONTWRITEBYTECODE": "1",
           "TIXOLOGY_ORIGIN": origin, "TIXOLOGY_PROJECT": project, "TIXOLOGY_PROFILE": "fixture"}
    manager_env = {**env, "HOME": str(settings), "TIXOLOGY_SECRET_KEY": f"{2:064x}"}
    manager_env.pop("TIXOLOGY_PROFILE")
    logs = []

    def child(*commands, **options):
        return subprocess.Popen([cli, *commands], cwd=workspace, env=manager_env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **options)

    def run(phase, ticket, endpoint=None, selected=policy, on_ready=None):
        lease = leases[ticket]
        fd = endpoint.fileno() if endpoint else -1
        child_args = [sys.executable, str(Path(__file__).resolve()), "--child", phase, str(cli),
                      ticket, lease["generation"], str(lease["revision"]), str(selected), str(fd)]
        worker_env = {**env, "XDG_STATE_HOME": str(root / "worker-state"), "TIX_TEST_SESSION_KEY": "3",
                      "TIX_TEST_SESSION_COMMAND": json.dumps(child_args)}
        started = time.monotonic()
        with subprocess.Popen([broker, "--exact", "session::tests::isolated_exact_claim_session", "--nocapture"],
                              cwd=workspace, env=worker_env, pass_fds=() if fd < 0 else (fd,),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as session:
            prefix = b""
            try:
                if on_ready is not None:
                    limit = time.monotonic() + 12
                    while b"custody-ready" not in prefix and time.monotonic() < limit and len(prefix) < 4096:
                        if not select.select([session.stdout], [], [], 0.1)[0]:
                            continue
                        block = os.read(session.stdout.fileno(), 1024)
                        if not block:
                            break
                        prefix += block
                    assert b"custody-ready" in prefix, "worker never reached verified custody"
                    on_ready()
                out, err = session.communicate(timeout=24)
            except BaseException:
                finish(session)
                raise
        out = prefix.decode() + out
        logs.append(out + err)
        assert session.returncode == 0, (phase, session.returncode, out, err)
        print(f"{phase} {ticket}: {(time.monotonic() - started) * 1000:.1f} ms", flush=True)
        return out

    with ExitStack() as stack:
        provider = child("secrets", "supervise", "--checkouts", checkouts, "--recipes", recipes)
        stack.callback(lambda: logs.extend(finish(provider)))
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline and provider.poll() is None:
            status = send("POST", "/tasks/build/secret-readiness", {"worker": worker})
            if status["references"][0].get("checkout_generation"):
                break
            time.sleep(0.1)
        else:
            raise AssertionError(("scoped provider never acquired checkout", provider.poll(), finish(provider)))
        left, right = socket.socketpair()
        stack.enter_context(left)
        with right:
            controller = child("secrets", "recipient-controller", "--fd", str(right.fileno()),
                               "--recipes", recipes, "--policy-sha256", checksum, pass_fds=(right.fileno(),))
        stack.callback(lambda: logs.extend(finish(controller)))
        # Provider readiness is confirmed separately via the supervised manager.
        time.sleep(0.3)
        run("plain", "plain")
        run("denied", "build")
        run("denied", "build", left, wrong)
        for name in names:
            run("consume", name, left)
            assert paths[name].read_text() == values[name]
        death = run("death", "publish", left)
        [socket_path] = [Path(line.removeprefix("closed-parent ")) for line in death.splitlines()
                         if line.startswith("closed-parent ")]
        deadline = time.monotonic() + 5
        while socket_path.exists() and time.monotonic() < deadline:
            time.sleep(0.03)
        assert not socket_path.exists(), "recipient kept custody after its parent exited"

        leases["expiry"] = send("POST", "/tasks/expiry/claim", {"lease_seconds": 7}, actor=3)
        run("expiry", "expiry", left)

        def takeover():
            replacement = send("POST", "/tasks/build/force", {"lease_seconds": 60})
            assert replacement["generation"] != leases["build"]["generation"]

        run("takeover", "build", left, on_ready=takeover)
        run("denied", "build", left)
    for value in values.values():
        assert all(value not in item for item in logs), "canary appeared in output"
        for path in root.rglob("*"):
            if path.is_file() and path not in fixture_inputs and path not in paths.values():
                assert value.encode() not in path.read_bytes(), "canary appeared outside the trusted consumer"


def driver(phase, cli, ticket, generation, revision, policy, fd):
    binding = {"ticket": ticket, "generation": generation}
    config = (Path(policy), int(fd)) if int(fd) > 2 else None
    if config:
        os.set_inheritable(config[1], False)
    try:
        with managed_secrets.start(cli, os.environ, binding, int(revision), config) as session:
            if phase == "plain":
                assert session.receipt is None
                return
            assert phase in {"consume", "death", "expiry", "takeover"}, "unauthorized worker acquired a recipient"
            assert session.receipt is not None
            path = session.receipt["path"]
            env = {**os.environ, managed_secrets.SOCKET: path,
                   managed_secrets.CAPABILITY: session.receipt["capability"]}

            def invoke(*args, code=0):
                result = subprocess.run([cli, "secrets", *args], env=env, capture_output=True, timeout=14)
                assert result.returncode == code, (args[0], result.returncode)
                assert not result.stdout and (code != 0 or not result.stderr), "unexpected consumer output"

            invoke("recipient-probe")
            if phase == "death":
                print(f"closed-parent {path}", flush=True)
                os._exit(0)
            if phase in {"expiry", "takeover"}:
                print("custody-ready", flush=True)
                assert session.process.wait(timeout=12) in (0, 1)
            else:
                invoke("consume", "publish" if ticket == "build" else "build", code=1)
                invoke("exec", ticket, "--", "/usr/bin/false", code=2)
                invoke("consume", ticket)
        assert not Path(path).exists()
    except ValueError:
        if phase != "denied":
            raise
    else:
        assert phase != "denied"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("native", "workerd"), required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--broker-test", type=Path, required=True)
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    broker = args.broker_test.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="tix-scoped-recipient-", dir="/tmp") as state:
        root = Path(state).resolve()
        host = native if args.host == "native" else suite_worker()
        with host(root / "host") as origin:
            exercise(origin, build_signer(), cli, broker, root)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--child"]:
        driver(*sys.argv[2:])
    else:
        main()
