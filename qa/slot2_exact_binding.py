"""Verify exact binding recovery with disposable hosts and a mocked native keystore."""

import argparse
from contextlib import closing, contextmanager
import hashlib
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from threading import Thread
from urllib.parse import urlsplit

from run import native, worker
from slot2_exact_claim import BRANCH, BUILDER, OPERATOR, PROJECT, TARGET, signed

ROOT = Path(__file__).resolve().parents[1]
PROFILE = "agent-0123456789abcdef0123456789"
CLAIM_ROUTE = PROJECT + "/tasks/target/claim"
CLI_WRAPPER = '''#!/usr/bin/env python3
import json, os, subprocess, sys
os.environ["TIX_TEST_CLI_ARGUMENTS"] = json.dumps(["tix", *sys.argv[1:]])
exe = os.environ["TIX_TEST_CLI"]
result = subprocess.run([exe, "--exact", "session::tests::cli_child", "--quiet", "--nocapture"],
                        stdout=subprocess.PIPE)
sys.stdout.buffer.write(result.stdout.removeprefix(b"\\nrunning 1 test\\n"))
sys.exit(result.returncode)
'''
HOST = '''#!/usr/bin/env python3
import json, os, subprocess, sys
from pathlib import Path
assert "TIXOLOGY_LEASE_TOKEN" not in os.environ
assert "TIXOLOGY_SECRET_KEY" not in os.environ
context = Path(os.environ["TIXOLOGY_CLAIM_CONTEXT"])
snapshot = json.loads(context.read_text())
assert snapshot["task"]["id"] == "target"
assert snapshot["execution_brief"]["payload"]["task"]["document"]["description"] == "Required exact assignment."
hook = Path(os.environ["TIXOLOGY_TURN_HOOK"]).with_name("intake-hook.py")
event = {"hookEventName":"SessionStart", "conversationId":"a11a1111-aaaa-4444-bbbb-111111111111"}
startup = subprocess.check_output([sys.executable, hook, "--assigned-hook"], input=json.dumps(event), text=True)
prompt = json.loads(startup)["injectSteps"][0]["ephemeralMessage"]
assert prompt.count("Required exact assignment.") == 1
assert "jq " not in prompt
'''


@contextmanager
def proxy(*, drop_response=None):
    class Forward(BaseHTTPRequestHandler):
        def do_GET(self):
            self.forward()

        def do_POST(self):
            self.forward()

        def forward(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.server.routes.append((self.command, self.path))
            if self.path == CLAIM_ROUTE:
                self.server.claims.append(body)
                self.server.check_journal(body)
            destination = urlsplit(self.server.upstream)
            with closing(HTTPConnection(destination.hostname, destination.port, timeout=10)) as upstream:
                upstream.request(self.command, self.path, body, dict(self.headers))
                response = upstream.getresponse()
                payload = response.read()
            self.send_response(response.status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if self.path == CLAIM_ROUTE and response.status == 200:
                self.server.token = json.loads(payload)["token"]
                if self.server.drop:
                    self.server.drop = False
                    return
            if drop_response is None or not drop_response(self.command, self.path, response.status):
                self.wfile.write(payload)

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Forward) as server:
        server.routes = []
        server.claims = []
        server.drop = True
        server.token = None
        server.check_journal = lambda _body: None
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server, f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def exercise(root, origin, server, signer, cli):
    def send(method, path, *args, **kwargs):
        return signed(origin, signer, method, PROJECT + path, *args, **kwargs)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    send("POST", "/grants", {"id": "slot2", "parent_id": "root-task", "recipient": BUILDER,
                            "branch": BRANCH, "actions": ["read", "claim"], "delegable": False}, expect=201)
    for ticket, path, priority in (("target", TARGET, 0), ("earlier", BRANCH + "earlier/", 100)):
        send("POST", "/nodes", {"id": ticket, "path": path, "title": ticket, "priority": priority,
                                "document": {"description": "Required exact assignment."}}, expect=201)
    ready = send("GET", "/tasks/ready", actor=2)
    assert [row["id"] for row in ready] == ["earlier", "target"]

    def status(ticket):
        return send("GET", f"/tasks/{ticket}/status")

    before = status("target"), status("earlier")
    request = {"lease_seconds": 900, "exact": {"operation_id": "a" * 64, "path": TARGET,
               "signer": BUILDER, "grant": "slot2", "version": ready[1]["version"], "previous_generation": None}}
    operation = {"origin": origin, "project": PROJECT.split("/")[-1], "ticket": "target", "request": request}
    authorization = send("POST", "/tasks/target/comment", {"comment": json.dumps(operation)})
    [verified] = send("GET", "/tasks/target/turns", actor=2)["updates"]
    assert verified["sequence"] == authorization["sequence"] and verified["owner"] == OPERATOR
    operation_file = root / "authorized.json"
    operation_file.write_text(verified["comment"])
    destination = root / "destination"
    destination.mkdir(mode=0o700)
    journal = destination / "operation.json"
    binding = destination / "binding.json"

    inventory = root / "state/tixology/credentials" / (hashlib.sha256(b"").hexdigest() + ".json")
    inventory.parent.mkdir(parents=True)
    inventory.write_text(json.dumps({"workers": {PROFILE: {
        "origin": origin, "project": operation["project"], "public_key": BUILDER, "created": 1, "processes": {},
    }}, "leases": {}}))
    store = root / "mock-keystore"
    tix = root / "fixture-tix"
    tix.write_text(CLI_WRAPPER)
    tix.chmod(0o700)
    host = root / "agy"
    host.write_text(HOST)
    host.chmod(0o700)
    logs = []

    def run(args, *, key=2, profile=PROFILE, bound=False):
        env = {**os.environ, "TIX_TEST_SESSION_COMMAND": json.dumps(list(map(str, args))),
               "TIX_TEST_SESSION_KEY": str(key), "TIX_TEST_LEASE_STORE": str(store), "TIX_TEST_CLI": str(cli),
               "TIXOLOGY_ORIGIN": origin, "TIXOLOGY_PROJECT": operation["project"], "TIXOLOGY_PROFILE": profile,
               "TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE": "1", "TIXOLOGY_RECOVERY_BUDGET_MS": "0"}
        if bound:
            env["TIXOLOGY_TURN_BINDING"] = str(binding)
        result = subprocess.run([cli, "--exact", "session::tests::isolated_exact_claim_session", "--quiet", "--nocapture"],
                                cwd=root, env=env, capture_output=True, timeout=20)
        logs.extend((result.stdout, result.stderr))
        return result

    start = [tix, "claim-exact", "--operation", operation_file, "--state-dir", destination, "--execution-brief"]
    replay = [tix, "claim-exact", "--operation", journal, "--state-dir", destination]

    def expect(result, code, message=None):
        assert result.returncode == code, result.stderr.decode(errors="replace")
        if message:
            assert message in result.stderr, result.stderr.decode(errors="replace")

    expect(run(start, key=1), 2, b"signer")
    expect(run(start, profile="unmanaged"), 2, b"managed")
    assert not journal.exists() and not server.claims and before == (status("target"), status("earlier"))

    binding.write_text('{"ticket":"earlier"}')
    binding.chmod(0o600)
    expect(run(start), 2, b"binding")
    assert binding.read_text() == '{"ticket":"earlier"}' and not server.claims
    binding.unlink()

    def check_journal(body):
        assert stat.S_IMODE(journal.stat().st_mode) == 0o600
        expected = request | {"execution_brief": "execution-brief-v1"}
        assert json.loads(journal.read_bytes()) == operation | {"request": expected}
        assert json.loads(body) == expected

    server.check_journal = check_journal
    expect(run(start), 3)  # The server commits, but the HTTP response body is lost.
    assert not binding.exists() and len(server.claims) == 1
    acquired = status("target")
    assert acquired["status"] == "claimed" and acquired["claimant"] == BUILDER
    assert status("earlier") == before[1]

    expect(run(replay), 3)  # Missing mock store interrupts local token persistence.
    assert not binding.exists() and status("target") == acquired and len(server.claims) == 2
    store.mkdir(mode=0o700)
    recovered = run(replay)
    expect(recovered, 0)
    assert b"execution_brief" in recovered.stdout and b"Required exact assignment." in recovered.stdout
    original = binding.read_bytes()
    file_id = binding.stat().st_ino
    record = json.loads(original)
    assert stat.S_IMODE(binding.stat().st_mode) == 0o600
    assert record == {"origin": origin, "project": operation["project"], "ticket": "target",
                      "claim": hashlib.sha256(server.token.encode()).hexdigest(),
                      "signer": BUILDER, "generation": acquired["generation"]}
    expect(run(replay), 0)
    assert binding.read_bytes() == original and binding.stat().st_ino == file_id
    assert status("target") == acquired
    assert len(server.claims) == 4 and len(set(server.claims)) == 1

    operation_file.write_text(json.dumps(operation | {"ticket": "earlier"}))
    expect(run(start), 2, b"operation")
    assert binding.read_bytes() == original and len(server.claims) == 4
    operation_file.write_text(json.dumps(operation))
    foreign = json.dumps(record | {"generation": "c" * 64})
    binding.write_text(foreign)
    expect(run(start), 2, b"binding")
    assert binding.read_text() == foreign and len(server.claims) == 4
    binding.write_bytes(original)

    expect(run([tix, "session", "check"], bound=True), 0)
    expect(run([tix, "claim-next"], bound=True), 0)
    expect(run(["/usr/bin/env", f"TIXOLOGY_TURN_BINARY={tix}", "TIXOLOGY_RECOVERY_BUDGET_MS=3000", sys.executable,
                ROOT / "integrations/agent-turn/scripts/agent-launch.py", "--expected-signer", BUILDER,
                "--", host], bound=True), 0)
    assert json.loads(binding.with_suffix(".json.exit.json").read_text())["binding"] == record
    assert status("earlier") == before[1] and status("target") == acquired
    assert not any(method == "POST" and path.endswith("/claim-next") for method, path in server.routes)
    assert len(list(store.iterdir())) == 1
    public = [*logs, original, journal.read_bytes(), inventory.read_bytes(),
              binding.with_suffix(".json.exit.json").read_bytes()]
    assert all(server.token.encode() not in row and f"{2:064x}".encode() not in row for row in public)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--cli-test", type=Path, required=True)
    parser.add_argument("--signer", type=Path, required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    args = parser.parse_args()
    if args.host == "native" and args.native is None:
        parser.error("native requires --native")
    if args.host == "workerd" and args.worker_config is None:
        parser.error("workerd requires --worker-config")
    for name in list(os.environ):
        if name.startswith(("TIXOLOGY_", "TIX_TEST_")):
            del os.environ[name]
    with tempfile.TemporaryDirectory(prefix="slot2-exact-binding-") as directory:
        root = Path(directory).resolve()
        os.environ.update(XDG_CONFIG_HOME=str(root / "config"), XDG_STATE_HOME=str(root / "state"),
                          CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"),
                          CLOUDFLARE_CF_FETCH_ENABLED="false", PYTHONDONTWRITEBYTECODE="1")
        with proxy() as (server, origin):
            host = (native(root / "server", executable=args.native, advertised_origin=origin)
                    if args.host == "native" else worker(root / "server", config=args.worker_config,
                                                         advertised_origin=origin))
            with host as server.upstream:
                exercise(root, origin, server, args.signer.resolve(), args.cli_test.resolve())
    print(f"Exact binding recovery passed on {args.host}")


if __name__ == "__main__":
    main()
