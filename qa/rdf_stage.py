"""Exercise normal signed multipart Turtle import and scoped retrieval on loopback."""

import argparse
from contextlib import closing, contextmanager, ExitStack
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit
import uuid

ROOT = Path(__file__).resolve().parents[1]

ROUTE = "/imports/rdf-stage"
SPECIFICATION = "/spec/repository/"
HISTORY = "/history/repository/"
HISTORY_SOURCE = "history-" + "a" * 12
FIXTURE = '<urn:qa:old> <urn:qa:preserved> "until commit" .\n'
PART_ROUTE = re.compile(r"/imports/rdf-stage/([a-f0-9]+)/parts/(\d+)$")
COMMIT_ROUTE = re.compile(r"/imports/rdf-stage/([a-f0-9]+)/commit$")


class Relay(ThreadingHTTPServer):
    def __init__(self, upstream):
        super().__init__(("127.0.0.1", 0), Handler)
        self.upstream = urlsplit(upstream)
        self.interrupt = None
        self.interrupted = threading.Event()
        self.continue_response = threading.Event()
        self.upload_id = None
        self.observations = []
        self.legacy_rdf = False
        self.drop_once = set()
        self.replays = {}

    def hold_next(self, kind):
        self.interrupt = kind
        self.interrupted.clear()
        self.continue_response.clear()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def forward(self):
        if self.server.legacy_rdf and self.command == "GET" and self.path.endswith(ROUTE):
            self.server.observations.append(("GET", self.path, 404, 0, 0, 0))
            self.send_error(404)
            return
        upstream = self.server.upstream
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        headers = {name: value for name, value in self.headers.items()
                   if name.lower() not in {"connection", "transfer-encoding"}}
        if (self.command == "POST" and self.server.interrupt == "before-commit"
                and COMMIT_ROUTE.search(self.path)):
            self.server.interrupt = None
            self.server.interrupted.set()
            self.server.continue_response.wait(timeout=30)
        with closing(http.client.HTTPConnection(upstream.hostname, upstream.port, timeout=30)) as request:
            started = time.monotonic()
            request.request(self.command, self.path, body=data or None, headers=headers)
            response = request.getresponse()
            result = response.read()
            status, response_headers = response.status, response.getheaders()
        path = self.path
        part = PART_ROUTE.search(path)
        self.server.observations.append((
            self.command, path, status, len(data), len(result), (time.monotonic() - started) * 1000,
        ))
        if self.command == "POST" and status == 200 and (
            path in self.server.drop_once or path in self.server.replays
        ):
            self.server.replays.setdefault(path, []).append((
                hashlib.sha256(data).digest(),
                hashlib.sha256(self.headers["Authorization"].encode()).digest(),
                hashlib.sha256(result).digest(),
            ))
            if path in self.server.drop_once:
                self.server.drop_once.remove(path)
                if not path.endswith("/commit"):
                    self.close_connection = True
                    return
                # Keep the successful headers but interrupt the response body.
                self.send_response(status)
                self.send_header("Content-Length", str(len(result)))
                self.end_headers()
                self.wfile.write(result[:1])
                self.close_connection = True
                return
        if self.command == "POST" and status < 300 and (
            (path.endswith(ROUTE) and self.server.interrupt == "begin")
            or (part and int(part[2]) == 1 and self.server.interrupt == "part")
            or (COMMIT_ROUTE.search(path) and self.server.interrupt == "commit")
        ):
            self.server.interrupt = None
            self.server.upload_id = json.loads(result)["id"]
            self.server.interrupted.set()
            self.server.continue_response.wait(timeout=30)
            self.close_connection = True
            return
        self.send_response(status)
        for name, value in response_headers:
            if name.lower() not in {"connection", "transfer-encoding", "content-length"}:
                self.send_header(name, value)
        self.send_header("Content-Length", str(len(result)))
        self.end_headers()
        try:
            self.wfile.write(result)
        except (BrokenPipeError, ConnectionResetError):
            pass

    do_GET = forward
    do_POST = forward


@contextmanager
def relay(upstream):
    with Relay(upstream) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server, f"http://127.0.0.1:{server.server_port}"
        finally:
            server.continue_response.set()
            server.shutdown()
            thread.join(timeout=5)


@contextmanager
def hosted(host, state, **options):
    with relay("") as (proxy, origin), ExitStack() as running:
        def restart():
            running.close()
            upstream = running.enter_context(host(state, advertised_origin=origin, **options))
            proxy.upstream = urlsplit(upstream)

        restart()
        yield proxy, origin, restart


def exercise(cli, proxy, origin, restart, state, output, source_tree=ROOT):
    state, output = Path(state).resolve(), Path(output).resolve()
    state.mkdir(parents=True, exist_ok=True)
    output.mkdir(parents=True, exist_ok=True)
    project = "rdf-stage-" + uuid.uuid4().hex[:12]
    base = {name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")}
    base.update(TIXOLOGY_ORIGIN=origin, TIXOLOGY_PROJECT=project,
                XDG_CONFIG_HOME=str(state / "config"), XDG_STATE_HOME=str(state / "state"))
    signers = {name: {**base, "TIXOLOGY_SECRET_KEY": f"{index:064x}"}
               for index, name in enumerate(("operator", "publisher", "builder", "outsider"), 1)}

    def command(actor, *args, data=None, quiet=False, expect=0):
        reply = subprocess.run([cli, *args], env=signers[actor], cwd=state, input=data,
                               capture_output=True, timeout=50)
        if expect:
            assert reply.returncode, (actor, args, reply.stdout)
            return reply.stderr
        assert not reply.returncode, (actor, args, reply.stderr)
        return reply.stdout if quiet else json.loads(reply.stdout)

    def post(actor, path, body):
        return command(actor, "request", "POST", path, "--json", "-",
                       data=json.dumps(body).encode())

    def export(actor, destination, source, *, denied=False):
        query = json.dumps({"mode": "import", "destination": destination, "source": source})
        return command(actor, "export", "turtle", "-", data=query.encode(),
                       quiet=True, expect=int(denied))

    def grant(actor, parent, branch, actions):
        principal = command(actor, "pubkey", quiet=True).decode().strip()
        post("operator", "/grants", {"id": actor + "-" + parent, "parent_id": parent,
                                     "recipient": principal, "branch": branch,
                                     "actions": actions, "delegable": False})
        return principal

    def claim_binding(actor, principal, path):
        # This fixture checks signed ontology reads. Use a fixture binding
        # from the signed claim receipt without writing a lease to a keychain.
        claim = command(actor, "claim-next", "--lease-seconds", "900")
        binding = dict(project=project, ticket=claim["task"]["id"], origin=origin,
                       signer=principal, claim=claim["claim_id"], generation=claim["generation"])
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
            json.dump(binding, stream)
        return binding

    command("operator", "bootstrap", quiet=True)
    grant("publisher", "root-spec", SPECIFICATION, ["read", "write"])
    grant("publisher", "root-history", HISTORY, ["read", "append"])
    grant("builder", "root-spec", SPECIFICATION, ["read"])
    grant("builder", "root-history", HISTORY, ["read"])
    builder = grant("builder", "root-task", "/task/rdf-qa/", ["read", "claim"])
    post("operator", "/nodes", {"id": "rdf-qa", "path": "/task/rdf-qa/", "title": "RDF QA"})
    command("publisher", "import", "turtle", SPECIFICATION, "specification", "-",
            data=FIXTURE.encode(), quiet=True)
    cas = ("import", "turtle", SPECIFICATION, "pinned-version", "-",
           "--policy", "trust_import")
    first = FIXTURE.encode()
    changed = b"<urn:new> <urn:p> <urn:o> .\n"
    command("publisher", *cas, "--expected-version", "0", data=first, quiet=True)
    assert export("builder", SPECIFICATION, "pinned-version") == first
    before = len(proxy.observations)
    stale = command("publisher", *cas, "--expected-version", "0", data=changed, expect=1)
    assert b"HTTP 409" in stale, stale
    attempt = proxy.observations[before:]
    assert any(row[1].endswith(ROUTE) and row[2] == 409 for row in attempt)
    assert all(not row[1].endswith("/version") and "/parts/" not in row[1]
               and not row[1].endswith("/imports") for row in attempt)
    assert export("builder", SPECIFICATION, "pinned-version") == first
    def replay_pinned(args, source, payload, version):
        proxy.hold_next("commit")
        with subprocess.Popen(
            [cli, *args], cwd=state, env=signers["publisher"],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        ) as child:
            try:
                child.stdin.write(payload)
                child.stdin.close()
                assert proxy.interrupted.wait(timeout=45), (
                    child.stderr.read(2048) if child.poll() is not None else "pending commit receipt"
                )
                assert export("builder", SPECIFICATION, source) == payload
                receipt = command("publisher", "request", "GET", f"{ROUTE}/{proxy.upload_id}")
                assert receipt["version"] == version
            finally:
                child.kill()
                child.wait(timeout=8)
                proxy.continue_response.set()
        before = len(proxy.observations)
        assert command("publisher", *args, data=payload) == receipt["result"]
        assert all(not row[1].endswith("/version") and "/parts/" not in row[1]
                   for row in proxy.observations[before:])
        assert export("builder", SPECIFICATION, source) == payload

    replay_pinned((*cas, "--expected-version", "1", "--operation", "lost-version-commit"),
                  "pinned-version", changed, 2)
    replay_pinned(("import", "turtle", SPECIFICATION, "automatic-pinned", "-",
                   "--expected-version", "0"), "automatic-pinned", changed, 1)

    before = len(proxy.observations)
    proxy.legacy_rdf = True
    try:
        unsupported = command("publisher", *cas, "--expected-version", "2", data=first, expect=1)
        assert b"upgrade the service" in unsupported
    finally:
        proxy.legacy_rdf = False
    assert [(row[0], row[2]) for row in proxy.observations[before:]] == [("GET", 404)]
    assert export("builder", SPECIFICATION, "pinned-version") == changed
    before = len(proxy.observations)
    for flags in (["--expected-version", "-1"], ["--expected-version", "9007199254740991"],
                  ["--expected-version", "2", "--preflight"]):
        command("publisher", *cas, *flags, data=first, expect=1)
    command("publisher", "import", "beads", "/task/", "pinned-version", "-",
            "--expected-version", "2", data=b"", expect=1)
    command("publisher", "import", "turtle", "/task/", "pinned-version", "-",
            "--expected-version", "2", data=first, expect=1)
    assert len(proxy.observations) == before

    # Publish a competing revision after the pinned client's parts and
    # validation succeed, but before its commit reaches the service.
    proxy.hold_next("before-commit")
    competing = b"<urn:winner> <urn:p> <urn:o> .\n"
    with subprocess.Popen(
        [cli, *cas, "--expected-version", "2"], cwd=state, env=signers["publisher"],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    ) as child:
        try:
            child.stdin.write(first)
            child.stdin.close()
            assert proxy.interrupted.wait(timeout=45), (
                child.stderr.read(2048) if child.poll() is not None else "paused before commit"
            )
            command("publisher", *cas, data=competing, quiet=True)
        finally:
            proxy.continue_response.set()
        assert child.wait(timeout=45) != 0
        failure = child.stderr.read()
        assert any(code in failure for code in (b"HTTP 404", b"HTTP 409")), failure
    before = len(proxy.observations)
    assert b"HTTP 409" in command("publisher", *cas, "--expected-version", "2", data=first, expect=1)
    assert all("/parts/" not in row[1] and not row[1].endswith("/version")
               for row in proxy.observations[before:])
    assert export("builder", SPECIFICATION, "pinned-version") == competing
    initial = export("builder", SPECIFICATION, "specification")
    assert b"until commit" in initial
    binding_path = state / "binding.json"
    start = time.monotonic()
    binding = claim_binding("builder", builder, binding_path)
    claim_ms = (time.monotonic() - start) * 1000

    def intake_reads():
        samples = []
        last = None
        for _ in range(5):
            started = time.monotonic()
            last = command("builder", "request", "GET", "/tasks/rdf-qa/intake")
            samples.append((time.monotonic() - started) * 1000)
        return statistics.median(samples), len(json.dumps(last).encode())

    def fresh_claims(label, offset):
        samples = []
        for index in range(5):
            actor = f"{label}-{index}"
            signers[actor] = {**base, "TIXOLOGY_SECRET_KEY": f"{offset + index:064x}"}
            branch = f"/task/{actor}/"
            post("operator", "/nodes", {"id": actor, "path": branch, "title": "Scoped claim profile"})
            principal = grant(actor, "root-task", branch, ["read", "claim"])
            grant(actor, "root-spec", SPECIFICATION, ["read"])
            target = state / (actor + ".json")
            start = time.monotonic()
            result = claim_binding(actor, principal, target)
            samples.append((time.monotonic() - start) * 1000)
            assert result["ticket"] == actor and target.exists()
        return {"requests": len(samples), "median_ms": round(statistics.median(samples), 2),
                "max_ms": round(max(samples), 2)}

    prior = intake_reads()
    before_claims = fresh_claims("before", 10)
    capability = command("publisher", "request", "GET", ROUTE)
    assert capability["protocol"] == "rdf-stage-v1", capability
    scripts = ROOT / "integrations/agent-turn/scripts"
    sys.path.insert(0, str(scripts))
    try:
        from repository_ontology import read_ontology, read_worktree_file
    finally:
        sys.path.pop(0)

    def ontology_input(family):
        graph = read_ontology(lambda path: read_worktree_file(source_tree, path), family)
        file = state / f"{family}.ttl"
        file.write_bytes(graph.turtle())
        return file

    history = ontology_input("history")
    publisher = ROOT / "deploy/cloudflare/publish_ontology.py"
    revision = "a" * 40
    publish_history = """
import subprocess
import sys
from pathlib import Path
from publish_ontology import HISTORY, export_source, history_fit, publish_history
cli, file, source, revision = sys.argv[1:]
cli = [cli]
def upload(name, data):
    subprocess.run([*cli, 'import', 'turtle', HISTORY, name, '-', '--policy', 'conflict_on_change',
                    '--operation', revision], input=data, stdout=subprocess.DEVNULL, check=True)
print(publish_history(Path(file).read_bytes(), source, lambda name: export_source(cli, HISTORY, name),
                      upload, history_fit(cli, revision)))
"""

    def read_history():
        return subprocess.check_output(
            [sys.executable, publisher, "--origin", origin, "--project", project, "--tix", cli,
             "--read-history", HISTORY_SOURCE], env=signers["builder"], cwd=state, timeout=120,
        )

    def publish_repository_history():
        return subprocess.check_output(
            [sys.executable, "-c", publish_history, cli, history.resolve(), HISTORY_SOURCE, revision],
            env={**signers["publisher"], "PYTHONPATH": str(publisher.parent)}, cwd=state, timeout=180,
        )

    assert publish_repository_history().strip() == b"published"
    history_output = read_history()
    (output / "history.ttl").write_bytes(history_output)
    assert export("builder", SPECIFICATION, "specification") == initial
    assert publish_repository_history().strip() == b"verified"
    assert read_history() == history_output

    # Exercise the service's single-source equivalent replay independently
    # of the size of the repository history at the tested revision.
    direct_history = b"<urn:qa:a> <urn:qa:p> <urn:qa:b> .\n<urn:qa:c> <urn:qa:p> <urn:qa:d> .\n"
    command("publisher", "import", "turtle", HISTORY, "history-scratch", "-",
            "--operation", revision, data=direct_history, quiet=True)
    reversed_history = b"\n".join(reversed(direct_history.splitlines())) + b"\n"
    command("publisher", "import", "turtle", HISTORY, "history-scratch", "-",
            "--operation", "test-equivalent-history", data=reversed_history, quiet=True)
    assert export("builder", HISTORY, "history-scratch") == direct_history

    specification = ontology_input("specification")
    args = [cli, "import", "turtle", SPECIFICATION, "specification"]
    options = ["--policy", "trust_import"]

    @contextmanager
    def interrupt(kind, source, *, stdin):
        proxy.hold_next(kind)
        with source.open("rb") as inp, subprocess.Popen(
            [*args, "-" if stdin else source, *options], cwd=state, env=signers["publisher"],
            stdin=inp if stdin else subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        ) as child:
            try:
                assert proxy.interrupted.wait(timeout=45), child.stderr.read(2048) if child.poll() is not None else kind
                yield proxy.upload_id
            finally:
                child.kill()
                child.wait(timeout=8)
                proxy.continue_response.set()

    with interrupt("begin", specification, stdin=False) as begun_id:
        begun = command("publisher", "request", "GET", f"{ROUTE}/{begun_id}")
        assert len(begun["missing"]) > 2
        assert not any(PART_ROUTE.search(record[1]) and begun_id in record[1]
                       for record in proxy.observations)
        assert export("builder", SPECIFICATION, "specification") == initial

    restart()
    with interrupt("part", specification, stdin=True) as upload_id:
        assert upload_id == begun_id
        view = command("publisher", "request", "GET", f"{ROUTE}/{upload_id}")
        assert view["missing"] == begun["missing"][2:]
        assert export("builder", SPECIFICATION, "specification") == initial
        for actor in ("builder", "outsider"):
            command(actor, "request", "GET", f"{ROUTE}/{upload_id}", expect=1)
    assert export("builder", SPECIFICATION, "specification") == initial

    restart()
    assert export("builder", SPECIFICATION, "specification") == initial
    stage_route = f"/projects/{project}{ROUTE}"
    upload_route = f"{stage_route}/{upload_id}"
    retry_part = f"{upload_route}/parts/{view['missing'][0]}"
    exact_event_paths = {retry_part, f"{upload_route}/commit"}
    retry_paths = exact_event_paths | {
        stage_route, f"{stage_route}/version", f"{upload_route}/advance",
    }
    proxy.drop_once.update(retry_paths)
    start = len(proxy.observations)
    command("publisher", "import", "turtle", SPECIFICATION, "specification",
            specification, *options, quiet=True)
    assert not proxy.drop_once
    for path in retry_paths:
        first, retry, *_ = proxy.replays[path]
        assert first[0] == retry[0], path
        assert (first[1] == retry[1]) == (path in exact_event_paths), path
        if path.endswith("/commit"):
            assert len(proxy.replays[path]) == 2 and first[2] == retry[2]
    resumed_parts = [
        (part[1], int(part[2]))
        for record in proxy.observations[start:] if (part := PART_ROUTE.search(record[1]))
    ]
    assert resumed_parts == [
        (upload_id, number) for number in [view["missing"][0], *view["missing"]]
    ], resumed_parts
    visible = export("builder", SPECIFICATION, "specification")
    assert visible != initial and b"urn:tixology:repo:projectPurpose" in visible

    transfers = sum("/parts/" in record[1] for record in proxy.observations)
    command("publisher", "import", "turtle", SPECIFICATION, "specification", "-",
            *options, data=specification.read_bytes(), quiet=True)
    assert transfers == sum("/parts/" in record[1] for record in proxy.observations)
    assert visible == export("builder", SPECIFICATION, "specification")
    source_state = command("publisher", "request", "GET", f"{ROUTE}/{upload_id}")
    assert source_state["result"] is not None and not source_state["missing"]
    assert source_state["version"] == begun["version"] + 1
    assert b"urn:tixology:repo:projectPurpose" not in export("outsider", SPECIFICATION, "specification", denied=True)
    (output / "specification.ttl").write_bytes(visible)
    assert read_history() == history_output

    context = state / "context.json"
    helper_env = {**signers["builder"], "PYTHONPATH": str(scripts),
                  "TIXOLOGY_CLAIM_CONTEXT": str(context), "TIXOLOGY_TURN_BINARY": cli}
    materialize = """
import json, os, sys
from pathlib import Path
from intake import MAX_INTAKE_BYTES, read_context, save_payload, start_content
binding = json.loads(Path(sys.argv[1]).read_text())
binary = os.environ["TIXOLOGY_TURN_BINARY"]
context = read_context(binary, binding, os.environ, view="context")
intake = read_context(binary, binding, os.environ, view="intake",
                  revision=context["revision"], scope=context["scope_digest"])
path = Path(os.environ["TIXOLOGY_CLAIM_CONTEXT"])
save_payload(path, {"task": {"id": binding["ticket"]}, "context": context, "intake": intake})
prompt = start_content(path)
assert len(prompt.encode()) < MAX_INTAKE_BYTES
assert "read-ontology.py" in prompt
assert "urn:tixology:repo:projectPurpose" not in prompt
"""
    subprocess.run([sys.executable, "-c", materialize, binding_path], cwd=state,
                   env=helper_env, check=True, timeout=50)
    builder_view = subprocess.check_output(
        [sys.executable, scripts / "read-ontology.py", "--destination", SPECIFICATION, "specification"],
        env=helper_env, cwd=state, timeout=120,
    )
    (output / "worker-specification.ttl").write_bytes(builder_view)
    assert b"urn:tixology:repo:projectPurpose" in builder_view
    assert command("builder", "status", "rdf-qa")["generation"] == binding["generation"]
    after = intake_reads()
    after_claims = fresh_claims("after", 20)
    post("operator", "/nodes", {"id": "rdf-qa-fresh", "path": "/task/rdf-qa-fresh/",
                                "title": "RDF fresh claim"})
    grant("outsider", "root-task", "/task/rdf-qa-fresh/", ["read", "claim"])
    start = time.monotonic()
    command("outsider", "claim-next")
    denied_claim_ms = (time.monotonic() - start) * 1000
    parts = [record for record in proxy.observations if PART_ROUTE.search(record[1]) and record[2] < 300]
    print(json.dumps({
        "legacy_claim_ms": round(claim_ms, 2), "denied_fresh_claim_ms": round(denied_claim_ms, 2),
        "prepublication_scoped_claims": before_claims, "postpublication_scoped_claims": after_claims,
        "prepublication_intake_median_ms_and_bytes": prior,
        "postpublication_intake_median_ms_and_bytes": after,
        "successful_parts": len(parts), "largest_raw_part_bytes": max(record[3] for record in parts),
        "part_latency_median_ms": round(statistics.median(record[5] for record in parts), 2),
        "private_context_bytes": context.stat().st_size, "history_bytes": len(history_output),
        "specification_bytes": len(visible), "worker_specification_bytes": len(builder_view),
    }), flush=True)


if __name__ == "__main__":
    from run import native, worker

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--cli", type=lambda p: str(Path(p).resolve()), required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--source-tree", type=Path, default=ROOT)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="tix-staged-rdf-") as directory:
        directory = Path(directory)
        host = native if args.host == "native" else worker
        options = {"executable": args.native} if args.host == "native" else {"config": args.worker_config}
        with hosted(host, directory / "server", **options) as (proxy, origin, restart):
            exercise(args.cli, proxy, origin, restart, directory / "client", args.output, args.source_tree)
