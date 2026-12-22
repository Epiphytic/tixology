"""Verify claim recipient custody against disposable SQLite and workerd hosts."""

import argparse
from contextlib import ExitStack
import fcntl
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


def exercise(origin, signer, cli, broker, root, *, delegated=False):
    project = "scoped-recipient"
    worker = public(signer, 3)
    manager = public(signer, 2)
    trusted = public(signer, 5)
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
    from worker_selection import selection_query
    constrained = {"harness": "codex", "custom.cpu": "fast"}
    matching = {"version": 1, "capabilities": constrained}
    alternate = {"version": 1, "capabilities": {"harness": "claude"}}
    alternate_key = public(signer, 4)
    send("POST", "/grants", {"id": "alternate", "parent_id": "root-task", "recipient": alternate_key,
                             "branch": "/task/", "actions": ["read", "claim"]}, expect=201)
    leases = {}
    for name in (*names, "plain", "expiry"):
        path = "/task/build/expiry/" if name == "expiry" else f"/task/{name}/"
        document = {"execution_requirements": constrained} if name == "build" else {}
        send("POST", "/nodes", {"id": name, "path": path, "title": name, "document": document}, expect=201)
    ready = "/tasks/ready"
    def available(actor, selection=None):
        route = selection_query(ready, selection) if selection else ready
        return {task["id"] for task in send("GET", route, actor=actor)}

    assert available(3) == {"plain", "publish", "expiry"}
    assert available(4, alternate) == available(3)
    start = time.monotonic()
    for _ in range(20):
        assert available(3, matching) == {"plain", "publish", "expiry", "build"}
    print(f"20 matching scans over 4 tasks: {(time.monotonic() - start) * 1000:.1f} ms")
    send("POST", "/tasks/build/claim", {"lease_seconds": 60, "worker_selection": alternate}, actor=4, expect=409)
    override = alternate | {"ignore_preferences": True}
    leases["build"] = send("POST", "/tasks/build/claim", {"lease_seconds": 120, "worker_selection": matching}, actor=3)
    handoff = {"parent_id": "build", "idempotency_key": "handoff-test", "assignee": alternate_key,
               "task": {"id": "child", "path": "/task/build/child/", "title": "Second worker",
                        "document": {"execution_requirements": constrained}},
               "grants": [{"id": "child-worker", "parent_id": "root-task", "branch": "/task/build/child/",
                           "actions": ["read", "claim"]}]}
    send("POST", "/tasks/handoff", handoff, expect=201)
    send("POST", "/tasks/child/claim", {"lease_seconds": 60, "worker_selection": alternate}, actor=4, expect=409)
    send("POST", "/tasks/child/claim", {"lease_seconds": 120, "worker_selection": override}, actor=4)
    claim_start = time.monotonic()
    for name in ("publish", "plain"):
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
        version = "delegated-v1" if delegated and name == "publish" else "v1"
        if delegated and name == "publish":
            allowlist = private(settings / "delegated-providers.json",
                                json.dumps({"version": 1, "providers": ["synthetic"]}))
            state_directory = settings / "delegated-state"
            state_directory.mkdir(mode=0o700)
            helper = Path("/usr/bin/printf").resolve(strict=True)
            access = json.dumps({"value": values[name], "expires_at": int(time.time()) + 40},
                                separators=(",", ":"))
            command = json.dumps([str(helper), "%s", access], separators=(",", ":"))
            delegation = json.dumps({
                "consent": True, "provider": "synthetic", "account": "fixture",
                "allowlist": str(allowlist),
                "allowlist_sha256": hashlib.sha256(allowlist.read_bytes()).hexdigest(),
                "state_directory": str(state_directory),
                "argv_sha256": hashlib.sha256(command.encode()).hexdigest(),
                "sha256": hashlib.sha256(helper.read_bytes()).hexdigest(),
            }, separators=(",", ":"))
            # Turtle decodes its own escape layer before the recipe parses JSON.
            quoted = command.replace("\\", "\\\\")
            provider = f"r:command '{quoted}' ; r:delegation '{delegation}'"
        else:
            source = private(settings / f"{name}.json", json.dumps({"bundle": {"value": values[name]}}))
            fixture_inputs.add(source)
            provider = f'r:file "{source}"'
        recipe_text.append(f'<urn:fixture:{name}> r:reference "{name}" ; r:version "{version}" ; '
                           f'r:recipient "{worker}" ; r:recipient "{trusted}" ; r:scopedRecipient "true" ; '
                           f'r:preemptive "{str(name == "build").lower()}" ; {provider} .')
        scope = {"scope_kind": "project", "scope_path": "", "reference": name}
        send("POST", "/secrets/designate", scope | {"manager": manager, "max_ttl": 60,
                                                   "purpose": name, "recipients": [worker, trusted]})
        checkout.append(scope | {"ttl": 60})
    recipes = private(settings / "recipes.ttl", "\n".join(recipe_text))
    checkouts = private(settings / "checkout.json", json.dumps(checkout))
    if delegated:
        fixture_inputs.add(recipes)
    env = {"HOME": str(workspace), "PATH": os.environ["PATH"], "XDG_STATE_HOME": str(root / "manager-state"),
           "XDG_CONFIG_HOME": str(root / "worker-config"), "PYTHONDONTWRITEBYTECODE": "1",
           "TIXOLOGY_ORIGIN": origin, "TIXOLOGY_PROJECT": project, "TIXOLOGY_PROFILE": "fixture", "TIX_TEST_LEASE_STORE": str(root / "lease-store"),
           "TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE": "1"}
    if codex := os.getenv("TIX_QA_CODEX"):
        env.update(TIX_QA_CODEX=codex, CODEX_HOME=str(workspace / "codex"))
        Path(env["CODEX_HOME"]).mkdir(mode=0o700)
    manager_env = {**env, "HOME": str(settings), "TIXOLOGY_SECRET_KEY": f"{2:064x}"}
    manager_env.pop("TIXOLOGY_PROFILE")
    logs = []

    def child(*commands, **options):
        return subprocess.Popen([cli, *commands], cwd=workspace, env=manager_env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **options)

    def run(phase, ticket, endpoint=None, selected=policy, on_ready=None):
        lease = leases.get(ticket) if ticket.startswith("codex-") else leases[ticket]
        fd = endpoint.fileno() if endpoint else -1
        child_args = [sys.executable, str(Path(__file__).resolve()), "--child", phase, str(cli),
                      ticket, lease["generation"] if lease else "", str(lease["revision"]) if lease else "",
                      str(selected), str(fd)]
        worker_env = {**env, "XDG_STATE_HOME": str(root / "worker-state"), "TIX_TEST_SESSION_KEY": "5" if ticket == "trusted" else "3",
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
        assert session.returncode == 0, (phase, session.returncode)
        print(f"{phase} {ticket}: {(time.monotonic() - started) * 1000:.1f} ms", flush=True)
        return out

    def gate():
        check = subprocess.run([cli, "secrets", "task-readiness", "build", "--worker", worker],
                               cwd=workspace, capture_output=True, text=True, timeout=8,
                               env=manager_env | {"TIXOLOGY_SECRET_KEY": f"{1:064x}"})
        logs.append(check.stdout + check.stderr)
        return json.loads(check.stdout)["status"]

    def wait_ready(provider):
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline and provider.poll() is None:
            if gate() == "ready":
                return
            time.sleep(0.1)
        raise AssertionError(("scoped provider never acquired checkout", provider.poll()))

    assert gate() != "ready"
    with ExitStack() as stack:
        provider = child("secrets", "supervise", "--checkouts", checkouts, "--recipes", recipes)
        stack.callback(lambda: logs.extend(finish(provider)))
        wait_ready(provider)
        if delegated:
            account = hashlib.sha256(b"synthetic\nfixture").hexdigest()
            marker = private(state_directory / f"{account}-fixture.revoke", "synthetic-operation")
            try:
                duplicate = child("secrets", "supervise", "--checkouts", checkouts, "--recipes", recipes)
                out, err = duplicate.communicate(timeout=5)
                assert duplicate.returncode == 0, err
                assert json.loads(out)["status"] == "reused"
            finally:
                marker.unlink()
        left, right = socket.socketpair()
        stack.enter_context(left)
        with right:
            controller = child("secrets", "recipient-controller", "--fd", str(right.fileno()),
                               "--recipes", recipes, "--policy-sha256", checksum, pass_fds=(right.fileno(),))
        stack.callback(lambda: logs.extend(finish(controller)))
        send("POST", "/tasks/build/secret-readiness", {"worker": worker}, actor=3, expect=403)
        denied = send("POST", "/tasks/child/secret-readiness", {"worker": alternate_key})
        assert denied["references"][0]["status"] != "ready", denied
        run("plain", "plain")
        run("denied", "build")
        run("denied", "build", left, wrong)
        for name in names:
            if env.get("TIX_QA_CODEX"):
                probe = "codex-" + name
                send("POST", "/nodes", {"id": probe, "path": f"/task/{name}/{probe}/", "title": probe,
                                        "document": {"execution_requirements": constrained}}, expect=201)
                transcript = run("consume", probe, left)
                assert "Codex sandbox confirmed" in transcript
            elif delegated and name == "publish":
                def stop_provider():
                    assert list(state_directory.glob("*.revoke")), "no outstanding issued credential"
                    with (state_directory / f"{account}.lock").open("r+") as lock:
                        fcntl.flock(lock, fcntl.LOCK_EX)
                        provider.terminate()
                        deadline = time.monotonic() + 3
                        while gate() == "ready" and time.monotonic() < deadline:
                            time.sleep(0.05)
                        assert gate() != "ready", "draining supervisor still reports readiness"
                        assert provider.poll() is None, "draining supervisor exited before lock release"
                    logs.extend(finish(provider))
                    assert not list(state_directory.glob("*.revoke")), "stopped supervisor left issued credentials"
                run("delegated", name, left, on_ready=stop_provider)
                provider = child("secrets", "supervise", "--checkouts", checkouts, "--recipes", recipes)
                wait_ready(provider)
            else:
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
            replacement = send("POST", "/tasks/build/force", {"lease_seconds": 60, "worker_selection": matching})
            assert replacement["generation"] != leases["build"]["generation"]

        run("takeover", "build", left, on_ready=takeover)
        run("denied", "build", left)
        definition = {"type": "label", "matching": "any", "mode": "mandatory",
                      "allowed_values": ["metal", "cpu"]}
        send("PUT", "/eligibility-policy", {"version": 1, "expected_revision": 0,
                                            "fields": {"project.renderer": definition}})
        send("POST", "/nodes", {"id": "trusted", "path": "/task/publish/trusted/", "title": "Trusted",
                                 "document": {"execution_requirements": {"project.renderer": "metal"}}}, expect=201)
        selection = {"version": 1, "capabilities": {"project.renderer": "metal"}, "ignore_preferences": True}
        request = {"lease_seconds": 60, "worker_selection": selection}
        send("POST", "/grants", {"id": "trusted-session", "parent_id": "root-task", "recipient": trusted,
                                 "branch": "/task/publish/trusted/", "actions": ["read", "claim"]}, expect=201)
        send("POST", "/tasks/trusted/claim", request, actor=5, expect=409)
        route = "/eligibility-policy/sessions/" + trusted
        send("PUT", route, {"worker": alternate_key, "branch": "/task/publish/trusted/",
                            "policy_revision": 1, "capabilities": {"project.renderer": "metal"},
                            "ttl_seconds": 45})
        leases["trusted"] = send("POST", "/tasks/trusted/claim", request, actor=5)
        run("revoke", "trusted", left, on_ready=lambda: send("POST", route + "/revoke"))
        run("denied", "trusted", left)
        logs.extend(finish(provider))
        assert gate() != "ready"
        run("denied", "publish", left)
        assert time.monotonic() - claim_start < 115, "provider denial test approached lease expiry"
    if delegated and not env.get("TIX_QA_CODEX"):
        outcomes = {entry["request_id"] for item in logs for line in item.splitlines()
                    if line.startswith("{") and '"outcome":"encrypted"' in line
                    and '"recipe_version":"delegated-v1"' in line
                    for entry in [json.loads(line)]}
        assert len(outcomes) == 2, "two delegated consumes did not issue distinct credentials"
    for value in values.values():
        assert all(value not in item for item in logs), "canary appeared in output"
        for path in root.rglob("*"):
            if path.is_file() and path not in fixture_inputs and path not in paths.values():
                assert value.encode() not in path.read_bytes(), "canary appeared outside the trusted consumer"


def driver(phase, cli, ticket, generation, revision, policy, fd):
    reference = ticket.removeprefix("codex-")
    if reference != ticket:
        proof = Path.cwd() / (ticket + ".json")
        receipt = json.loads(subprocess.check_output([
            cli, "claim", ticket, "--lease-seconds", "90", "--turn-binding", str(proof),
            "--worker-capabilities", json.dumps({"harness": "codex", "custom.cpu": "fast"}),
        ], timeout=10))
        generation, revision = receipt["generation"], receipt["revision"]
        os.environ["TIXOLOGY_TURN_BINDING"] = str(proof)
    binding = {"ticket": ticket, "generation": generation}
    config = (Path(policy), int(fd)) if int(fd) > 2 else None
    if config:
        os.set_inheritable(config[1], False)
    try:
        with managed_secrets.start(cli, os.environ, binding, int(revision), config) as session:
            if phase == "plain":
                assert session.receipt is None
                return
            assert phase in {"consume", "delegated", "death", "expiry", "takeover", "revoke"}, "unauthorized worker acquired a recipient"
            assert session.receipt is not None
            path = session.receipt["path"]
            env = {**os.environ, managed_secrets.SOCKET: path,
                   managed_secrets.CAPABILITY: session.receipt["capability"]}

            def invoke(*args, code=0):
                result = subprocess.run([cli, "secrets", *args], env=env, capture_output=True, timeout=14)
                assert result.returncode == code, (args[0], result.returncode)
                assert not result.stdout and (code != 0 or not result.stderr), "unexpected consumer output"

            invoke("recipient-probe")
            if phase == "consume" and (codex := env.get("TIX_QA_CODEX")):
                from codex_preflight import signing_preflight
                _, env = session.configure(
                    [codex, "exec", "--strict-config", "--sandbox", "read-only", "Preflight only"],
                    env, cli,
                    lambda *args, **kw: signing_preflight(*args, **kw, verified_brief=True))
                print("Codex sandbox confirmed", flush=True)

            if phase == "death":
                print(f"closed-parent {path}", flush=True)
                os._exit(0)
            if phase in {"expiry", "takeover", "revoke"}:
                print("custody-ready", flush=True)
                assert session.process.wait(timeout=12) in (0, 1)
            else:
                invoke("consume", "publish" if reference == "build" else "build", code=1)
                invoke("exec", reference, "--", "/usr/bin/false", code=2)
                if phase == "delegated":
                    account = hashlib.sha256(b"synthetic\nfixture").hexdigest()
                    lock_path = Path(policy).parent / "delegated-state" / f"{account}.lock"
                    descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
                    with os.fdopen(descriptor, "r+") as lock:
                        fcntl.flock(lock, fcntl.LOCK_EX)
                        invoke("consume", reference, code=1)
                invoke("consume", reference)
                if phase == "delegated":
                    invoke("consume", reference)
                    print("custody-ready", flush=True)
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
    parser.add_argument("--delegated", action="store_true", help="use one synthetic delegated provider")
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    broker = args.broker_test.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="tix-scoped-recipient-", dir="/tmp") as state:
        root = Path(state).resolve()
        host = native if args.host == "native" else suite_worker()
        with host(root / "host") as origin:
            exercise(origin, build_signer(), cli, broker, root, delegated=args.delegated)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--child"]:
        driver(*sys.argv[2:])
    else:
        main()
