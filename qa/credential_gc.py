"""Check credential retirement with real CLI processes in a disposable macOS keychain or Linux Secret Service."""
import argparse
from contextlib import ExitStack, nullcontext
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from live_agent_turn import fixture


def verify(tix, server, root):
    if sys.platform.startswith("linux"):
        # qa/secret-service.sh supplies a fresh D-Bus session and an already bootstrapped project.
        if os.environ.get("TIX_QA_PRIVATE_SESSION") != "1":
            raise RuntimeError("use qa/secret-service.sh on Linux")
        provider = nullcontext(dict(os.environ, TIXOLOGY_PROFILE="demo"))
    else:
        provider = fixture(root, tix, server)
    with provider as base, ExitStack() as cleanup:
        env = {**base, "XDG_STATE_HOME": str(root / "state")}

        def call(*args, profile=None, data=None, ok=True):
            run = subprocess.run([tix, *args], input=json.dumps(data) if data is not None else "",
                                 text=True, capture_output=True,
                                 env={**env, "TIXOLOGY_PROFILE": profile or env["TIXOLOGY_PROFILE"]},
                                 timeout=15)
            assert run.returncode == 0 if ok else run.returncode != 0, (args, run.stderr)
            return run.stdout.strip()

        def new_worker(name):
            result = json.loads(call("subagent", "new", "--operation", name,
                                     "--grant", "read:/task/", "--grant", "claim:/task/"))
            return result["identity"]["profile"]

        def inventory():
            files = list((root / "state/tixology/credentials").glob("*.json"))
            assert len(files) == 1
            return json.loads(files[0].read_text())

        worker = new_worker("attached")
        fresh_env = {k: v for k, v in env.items() if k not in ("TIXOLOGY_ORIGIN", "TIXOLOGY_PROJECT")}
        cold_start = subprocess.run([tix, "--profile", worker, "claim-next"], cwd=root, env=fresh_env,
                                    text=True, capture_output=True, timeout=10)
        assert cold_start.returncode == 0 and json.loads(cold_start.stdout) is None, cold_start.stderr
        operator = call("pubkey")
        process = subprocess.Popen(["/bin/sleep", "60"])
        cleanup.callback(lambda: (process.terminate(), process.wait()) if process.poll() is None else None)
        call("credentials", "attach", "--pid", str(process.pid), profile=worker)
        call("credentials", "gc")
        assert call("pubkey", profile=worker)
        call("request", "POST", "/nodes", "--json", "-", data={"id": "first", "title": "First", "path": "/task/first/"})
        binding = root / "binding.json"
        call("claim-next", "--lease-seconds", "60", "--turn-binding", binding, profile=worker)
        entry = next(iter(inventory()["leases"]))
        def token_exists():
            if sys.platform.startswith("linux"):
                lookup = ["secret-tool", "lookup", "application", "org.tixology.cli",
                          "purpose", "nostr-signing", "version", "1", "profile", entry]
            else:
                lookup = ["/usr/bin/security", "find-generic-password", "-s", "org.tixology.cli.nostr.v1",
                          "-a", entry, env["TIXOLOGY_KEYCHAIN"]]
            return subprocess.run(lookup, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0

        assert token_exists()
        update = {**json.loads(binding.read_text()), "turn_id": "gc/first", "comment": "Done", "state": "completed"}
        first = call("turn-update", "--stdin", data=update, profile=worker)
        assert not token_exists() and not inventory()["leases"]
        assert call("turn-update", "--stdin", data=update, profile=worker) == first
        call("request", "POST", "/nodes", "--json", "-", data={"id": "second", "title": "Second", "path": "/task/second/"})
        call("claim-next", "--lease-seconds", "2", "--turn-binding", binding, profile=worker)
        entry = next(iter(inventory()["leases"]))
        assert token_exists()
        hook_env={**env,"TIXOLOGY_PROFILE":worker,"TIXOLOGY_TURN_BINDING":str(binding)}
        renewed=subprocess.run([tix,"heartbeat","second","--lease-seconds","5"],env=hook_env,capture_output=True,text=True)
        assert renewed.returncode==0, renewed.stderr
        deadline=json.loads(renewed.stdout)["expires_at"]
        assert inventory()["leases"][entry]["expires"]==deadline
        time.sleep(2.1)
        call("credentials","gc")
        assert token_exists()
        process.terminate()
        process.wait(timeout=5)
        time.sleep(max(0,deadline-time.time())+0.1)
        # Simulate a later normal invocation by expiring the scan-rate limiter.
        registry = next((root / "state/tixology/credentials").glob("*.json"))
        data = inventory()
        data["last_sweep"] = 0
        registry.write_text(json.dumps(data))
        assert call("pubkey") == operator
        assert not token_exists()
        assert inventory()["workers"] == {} and inventory()["leases"] == {}
        call("pubkey", profile=worker, ok=False)
        unlaunched = new_worker("never-launched")
        lookalike = "agent-" + "f" * 26
        unmanaged = call("key", "generate", profile=lookalike)
        call("credentials", "gc")
        assert call("pubkey", profile=unlaunched)
        data = inventory()
        data["workers"][unlaunched]["created"] -= 86401
        registry.write_text(json.dumps(data))
        call("credentials", "gc")
        call("pubkey", profile=unlaunched, ok=False)
        assert call("pubkey", profile=lookalike) == unmanaged and call("pubkey") == operator
        # Provision a direct child from stdin and hand off just its pinned public pointer.
        call("request","POST","/nodes","--json","-",data={"id":"parent","path":"/task/parent/","title":"Lead"})
        pointer = root / "child-identity.json"
        child_ticket = {"id":"assigned","path":"/task/parent/assigned/","title":"Assigned worker task"}
        provision_args = ("subagent","new","--parent","parent","--tix","-","--newkey","--nogrants",
                          "--operation","assigned-child","--identity-out",pointer)
        child = json.loads(call(*provision_args, data=child_ticket))
        assert json.loads(call(*provision_args, data=child_ticket)) == child
        assert json.loads(pointer.read_text()) == child["identity"]
        pinned_env = {k:v for k,v in fresh_env.items() if k != "TIXOLOGY_PROFILE"}
        pinned_env["TIXOLOGY_IDENTITY_FILE"] = str(pointer)
        selected = json.loads(subprocess.check_output([tix,"claim-next"],cwd=root,env=pinned_env,text=True))
        assert selected["task"]["id"] == "assigned" and selected["context"]["can_grant"] is False
        assert all(not grant["delegable"] for grant in child["result"]["grants"])
        resumed = json.loads(subprocess.check_output([tix,"next-task"],cwd=root,env=pinned_env,text=True))
        assert resumed["resumed"] and resumed["claim_id"] == selected["claim_id"] and "previously" in resumed["notice"]
        revoked = json.loads(call("subagent","revoke",child["identity"]["public_key"]))
        assert revoked["revoked"] > 0
        assert json.loads(subprocess.check_output([tix,"claim-next"],cwd=root,env=pinned_env,text=True)) is None
        print("Verified live-worker and operator retention, completion and retry, heartbeat renewal, expired-token cleanup, and orphaned or never-launched key collection.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tix", type=Path)
    parser.add_argument("server", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="tix-gc-") as work:
        verify(args.tix.resolve(), args.server.resolve(), Path(work))
