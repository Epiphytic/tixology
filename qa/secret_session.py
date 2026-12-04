"""Exercise recipient-encrypted delivery through the real CLI, Keychain and a disposable host."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

from live_agent_turn import SECURITY, command
from run import ROOT, native, worker


def exercise(host):
    cli = ROOT / "crates/cli/target/debug/tix"
    with tempfile.TemporaryDirectory(prefix="tix-secret-") as directory, ExitStack() as cleanup:
        root = Path(directory)
        env = {k: v for k, v in os.environ.items() if not k.startswith("TIXOLOGY_")}
        keychain = root / "fixture.keychain-db"
        password = secrets.token_hex(20)
        command([SECURITY, "create-keychain", "-p", password, keychain], env=env)
        cleanup.callback(command, [SECURITY, "delete-keychain", keychain], env=env)
        command([SECURITY, "unlock-keychain", "-p", password, keychain], env=env)
        state = root / "host"
        state.mkdir()
        origin = cleanup.enter_context(host(str(state)))
        env.update(TIXOLOGY_ORIGIN=origin, TIXOLOGY_PROJECT="secret-canary",
                   TIXOLOGY_KEYCHAIN=str(keychain), XDG_STATE_HOME=str(root / "state"),
                   XDG_CONFIG_HOME=str(root / "config"))

        def invoke(profile, *args, body=None):
            data = json.dumps(body) if body is not None else None
            return command([cli, "--profile", profile, *args], env=env, data=data)

        command([cli, "--profile", "operator", "key", "import"], env=env, data=f"{1:064x}")
        holder = invoke("worker", "key", "generate")
        manager = invoke("manager", "key", "generate")
        invoke("operator", "bootstrap")
        invoke("operator", "request", "POST", "/nodes", "--json", "-", body={
            "id": "ticket", "path": "/task/ticket/", "title": "Check credential custody"})
        invoke("operator", "delegate", "-", body={
            "id":"worker-claim", "parent_id":"root-task", "recipient":holder,
            "branch":"/task/ticket/", "actions":["read","claim","write"]})
        scope = dict(scope_kind="project", scope_path="", reference="test-token")
        invoke("operator", "secrets", "designate", "-", body={
            **scope, "manager":manager, "purpose":"Verify canary digest",
            "recipients":[holder], "max_ttl":300})
        invoke("manager", "secrets", "checkout", "-", body={**scope, "ttl":300})
        claim = json.loads(invoke("worker", "claim-next", "--lease-seconds", "300"))
        catalog = json.loads(invoke("worker", "secrets", "catalog", "ticket",
                                    "--generation", claim["generation"]))
        assert catalog["catalog"][0]["manager"] == manager

        value = secrets.token_hex(40)
        provider = root / "provider.json"
        provider.write_text(json.dumps({"bundle":{"value":value}}))
        provider.chmod(0o600)
        recipe = root / "recipes.ttl"
        recipe.write_text(
            '@prefix r: <urn:tixology:secret-recipe:> .\n'
            f'<urn:canary> r:reference "test-token" ; r:version "v1" ; '
            f'r:recipient "{holder}" ; r:file "{provider}" .\n')
        recipe.chmod(0o600)
        log = cleanup.enter_context((root / "manager.log").open("wb"))
        process = subprocess.Popen([cli, "--profile", "manager", "secrets", "serve",
                                    "--recipes", recipe], env=env, stdout=log, stderr=log)

        def stop():
            process.terminate()
            process.wait(timeout=10)
        cleanup.callback(stop)
        checker = root / "check.py"
        checker.write_text("import hashlib,sys\n"
                           "v=sys.stdin.buffer.read().rstrip(b'\\n')\n"
                           f"sys.exit(hashlib.sha256(v).hexdigest()!={hashlib.sha256(value.encode()).hexdigest()!r})\n")
        script = root / "worker.py"
        script.write_text(
            "import statistics,subprocess,sys,time\n"
            "cli,checker=sys.argv[1:]\n"
            "for _ in range(4):\n"
            "    if subprocess.run([cli,'secrets','fetch','test-token']).returncode==0: break\n"
            "    time.sleep(.3)\n"
            "else: sys.exit(1)\n"
            "samples=[]\n"
            "for _ in range(20):\n"
            "    start=time.monotonic()\n"
            "    subprocess.run([cli,'secrets','exec','test-token','--',sys.executable,checker],check=True)\n"
            "    samples.append((time.monotonic()-start)*1000)\n"
            "print(f'cache_ms={statistics.median(samples):.2f}',flush=True)\n"
            "subprocess.run([cli,'--profile','operator','claim','ticket','--force'],check=True,stdout=subprocess.DEVNULL)\n"
            "denied=subprocess.run([cli,'secrets','exec','test-token','--',sys.executable,checker])\n"
            "if denied.returncode==0: sys.exit('former claimant received a credential')\n"
            "subprocess.run([cli,'secrets','evict'],check=True)\n")
        started = time.monotonic()
        session = subprocess.run(
            [cli, "--profile", "worker", "secrets", "session", "ticket", claim["generation"],
             "--", sys.executable, script, cli, checker], env=env, capture_output=True,
            text=True, timeout=90)
        assert value not in session.stdout and value not in session.stderr, "credential in worker output"
        session.check_returncode()
        latency = next(float(line.removeprefix("cache_ms=")) for line in session.stdout.splitlines()
                       if line.startswith("cache_ms="))
        exported = invoke("operator", "export", "turtle", "-", body={"mode":"forest"})
        assert value not in exported
        for path in root.rglob("*"):
            if path.is_file() and path != provider:
                assert value.encode() not in path.read_bytes(), path
        print(f"{host.__name__}: verified canary delivery and eviction in {time.monotonic()-started:.2f}s; "
              f"20 cached consumer runs, median {latency:.2f} ms", flush=True)


if __name__ == "__main__":
    if sys.platform != "darwin":
        sys.exit("This fixture requires an isolated macOS Keychain.")
    hosts = {"native":native, "worker":worker}
    for name in sys.argv[1:] or hosts:
        exercise(hosts[name])
