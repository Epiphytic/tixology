"""Verify the signed knowledge CLI on SQLite and local workerd."""

import argparse
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from time import perf_counter
from urllib.parse import urlsplit

from run import ROOT, native, suite_worker


PROJECT = "ak12-cli"
FILE = "src/output.rs"
REVISION = "a" * 40
BODY = "Quartz output appeared after cache recovery."
EVIDENCE = "test:fixture-output"
SYMBOL = "render"
DECISION = "urn:tixology:repo:output-decision"


@contextmanager
def relay():
    class Forward(BaseHTTPRequestHandler):
        def forward(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            request = (json.loads(body) if self.server.legacy_previous_work
                       and self.path.endswith("/search") and body else {})
            previous_work = request.get("mode") == "previous_work"
            if previous_work and "offset" in request:
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"invalid previous work query fields"}')
                return
            upstream = urlsplit(self.server.upstream)
            with closing(HTTPConnection(upstream.hostname, upstream.port, timeout=15)) as client:
                client.request(self.command, self.path, body, dict(self.headers))
                reply = client.getresponse()
                payload = reply.read()
            if previous_work and reply.status == 200:
                legacy_page = json.loads(payload)
                legacy_page.pop("next_offset", None)
                payload = json.dumps(legacy_page).encode()
            key = (self.command, self.path)
            self.server.routes.append((key, reply.status))
            if self.server.observe:
                self.server.responses.append(json.loads(payload))
            self.send_response(reply.status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if key in self.server.drop:
                self.server.drop.remove(key)
                return
            self.wfile.write(payload)

        do_GET = do_POST = do_PUT = forward

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Forward) as server:
        server.routes = []
        server.observe = False
        server.legacy_previous_work = False
        server.responses = []
        server.drop = set()
        thread = Thread(target=server.serve_forever, args=(0.05,))
        thread.start()
        try:
            yield server, f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def exercise(cli, origin, state, profile, proxy, previous=None):
    env = dict(PATH=os.environ["PATH"], HOME=str(state), XDG_CONFIG_HOME=str(state / "config"),
               XDG_STATE_HOME=str(state / "state"), TIXOLOGY_ORIGIN=origin, TIXOLOGY_PROJECT=PROJECT)

    def invoke(*args, actor=1, data=None, extra_env=None, code=0, binary=cli):
        result = subprocess.run([binary, *args], cwd=state, capture_output=True, text=True,
                                env={**env, "TIXOLOGY_SECRET_KEY": f"{actor:064x}", **(extra_env or {})},
                                input=json.dumps(data) if data is not None else None, timeout=60)
        assert result.returncode == code, (args, result.returncode, result.stdout, result.stderr)
        if code:
            assert not result.stdout, result
            return result.stderr
        return result.stdout

    def read(*args, **options):
        return json.loads(invoke(*args, "--json", **options))

    def send(method, route, data=None, **kw):
        args = ("--json", "-") if data is not None else ()
        return json.loads(invoke("request", method, route, *args, data=data, **kw))

    invoke("bootstrap")
    for id, path in (("ticket", "/task/public/ticket/"), ("other", "/task/private/other/")):
        send("POST", "/nodes", {"id": id, "path": path, "title": "Quartz work"})
    send("POST", "/phases", {"id": "delivery", "path": "/task/public/"})
    send("POST", "/phases/delivery/accept", {"tasks": ["ticket"]})
    send("POST", "/history", {"id": "adr", "path": "/history/public/adr/", "title": "Quartz decision",
                               "kind": "adr", "commit": REVISION, "affected": ["ticket"]})
    send("POST", "/tasks/ticket/comment", {"comment": "Quartz attempt had a cold cache."})
    send("POST", "/imports", {"destination": "/spec/public/", "source": "implementation", "format": "turtle",
                               "content": f'''
@prefix tx: <urn:tixology:repo:> .
@prefix code: <https://tixology.dev/ontology/code/> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
tx:file code:physicalPath "{FILE}" .
tx:other-file code:physicalPath "src/other.rs" .
tx:symbol a code:Symbol ; code:label "{SYMBOL}" ; code:physicalMemberOf tx:file .
tx:other-symbol a code:Symbol ; code:label "{SYMBOL}" ; code:physicalMemberOf tx:other-file .
tx:output a tx:Capability ; tx:component "output" ; code:implementedBySymbol tx:symbol ; tx:file "{FILE}" .
<{DECISION}> a tx:Decision ; tx:affects tx:output ; rdfs:label "Use the cache result" ;
    tx:evidence <https://github.com/example/project/blob/{REVISION}/{FILE}#L2-L4> .
'''})
    for name, actor, branch, actions in (
        ("worker", 2, "/task/public/", ["read", "suggest", "claim"]),
        ("reviewer", 3, "/task/public/", ["read", "approve"]),
        ("reader", 4, "/task/public/ticket/", ["read"]),
    ):
        send("POST", "/grants", {"id": name, "parent_id": "root-task", "branch": branch,
                                 "recipient": invoke("pubkey", actor=actor).strip(), "actions": actions})

    direct = ("learn", "record", "output", BODY, "--ticket", "ticket", "--file", FILE,
              "--component", "output", "--confidence", "verification", "--evidence", EVIDENCE)
    receipt = read(*direct)
    assert receipt["disposition"] == "published" and receipt["body"] == BODY
    assert read("learn", "read", "output") == receipt
    assert read("knowledge", "read", "output") == receipt
    assert read(*direct) == receipt
    ack = invoke(*direct)
    assert ack.splitlines() == ["output · published"], ack
    assert BODY in invoke(*direct, "--legacy")
    different = (*direct[:3], "Different evidence.", *direct[4:])
    assert "409" in invoke(*different, code=1)
    assert "409" in invoke(*direct, actor=2, code=1)

    for flag, value in (("--ticket", "ticket"), ("--phase", "delivery"), ("--file", FILE), ("--component", "output")):
        assert "output" in {item["id"] for item in read("knowledge", flag, value)["items"]}
    assert read("knowledge", "--symbol", SYMBOL)["resolution"] == "ambiguous"
    assert "--file" in invoke("knowledge", "--symbol", SYMBOL)
    assert DECISION in {item["id"] for item in read("knowledge", "--symbol", SYMBOL, "--file", FILE)["items"]}
    assert read("decisions", "--file", FILE, "--limit", "1")["items"][0]["id"] == DECISION
    assert read("decisions", "--ticket", "ticket", "--limit", "1")["items"][0]["id"] == "adr"
    assert read("knowledge", "read", "adr", "--kind", "history")["commit"] == REVISION
    assert read("knowledge", "read", "delivery", "--kind", "phase")["id"] == "delivery"
    assert read("knowledge", "read", DECISION, "--kind", "rdf")
    history = read("history", "--ticket", "ticket")
    comment, = [item for item in history["items"] if item["kind"] == "comment"]
    assert read("knowledge", "read", comment["id"])["comment"] == "Quartz attempt had a cold cache."
    assert BODY in invoke("knowledge", "--file", FILE)
    assert EVIDENCE in invoke("knowledge", "--file", FILE, "--legacy")
    assert EVIDENCE not in invoke("knowledge", "--file", FILE, "--brief")
    assert BODY not in invoke("knowledge", "--file", FILE, "--evidence")
    assert "applicability" in invoke("knowledge", "--file", FILE, "--full")
    assert "More readable results matched" in invoke("knowledge", "--file", FILE, "--limit", "1")
    assert "Quartz attempt" in invoke("knowledge", "quartz")
    page = read("search", "quartz", "--path", "/task/public/", "--limit", "1")
    assert page["next_offset"] == 1 and page["hits"][0] not in read("search", "quartz", "--path", "/task/public/", "--offset", "1")["hits"]
    assert "No readable results matched" in invoke("search", "inapplicableword")
    past_end_search = ("search", "quartz", "--path", "/task/public/", "--offset", "100")
    past_end = read(*past_end_search)
    assert past_end["total"] > 0 and not past_end["hits"] and past_end["next_offset"] is None
    assert invoke(*past_end_search) == "No results on this page.\n"

    rights = read("learn", "help", "--ticket", "ticket", actor=2)
    assert rights["permissions"] == {"read": True, "write": False, "approve": False,
                                     "suggest": True, "administrator": False}
    assert "tix learn record ID TEXT --suggest --ticket ticket" in rights["commands"]
    assert all("--publish" not in command and "activate-version" not in command for command in rights["commands"])
    denied = invoke("learn", "help", "--ticket", "other", actor=2, code=1)
    missing = invoke("learn", "help", "--ticket", "missing", actor=2, code=1)
    assert denied == missing and "404" in denied
    denied = invoke("learn", "help", "--ticket", "ticket", "--phase", "delivery", actor=4, code=1)
    assert denied == missing
    suggestion = ("learn", "record", "idea", "Quartz needs a warm cache.", "--ticket", "ticket",
                  "--evidence", EVIDENCE)
    suggested = read(*suggestion, actor=2)
    assert suggested["disposition"] == "suggested" and suggested == read(*suggestion, actor=2)
    assert "idea" not in {item["id"] for item in read("search", "quartz", actor=2)["hits"]}
    assert read("learn", "read", "idea", "--suggestion", actor=2) == suggested
    assert "403" in invoke("learn", "record", "no-write", "Invalid publication.", "--ticket", "ticket", "--publish", actor=2, code=1)
    approved = read("learn", "approve", "idea", actor=3)
    assert approved["disposition"] == "published" and approved == read("learn", "approve", "idea", actor=3)
    assert read("learn", "read", "idea", actor=2) == approved
    assert invoke("learn", "approve", "idea", "--brief", actor=3) == "idea\n  Quartz needs a warm cache.\n"
    assert invoke("learn", "approve", "idea", "--evidence", actor=3) == f"idea\n  Evidence {EVIDENCE}\n"

    # Use a signed lease for the CLI's read-only selector without native credential storage.
    claim = send("POST", "/tasks/ticket/claim", {"lease_seconds": 300}, actor=2)
    bound = {"ticket": "ticket", "claim": claim["claim_id"], "generation": claim["generation"],
             "signer": invoke("pubkey", actor=2).strip(), "origin": origin, "project": PROJECT}
    path = state / "binding.json"
    path.touch(mode=0o600)
    path.write_text(json.dumps(bound))
    bound_env = {"TIXOLOGY_TURN_BINDING": str(path)}
    if previous:
        previous = previous.resolve()
        assert "execution-brief-v1" not in json.loads(invoke("claim-next", "--capabilities", binary=previous))["protocols"]
        assert "execution-brief-v1" in json.loads(invoke("claim-next", "--capabilities"))["protocols"]
        binding = path.read_bytes()
        proxy.routes.clear()
        for binary, flags in ((previous, ()), (cli, ("--execution-brief",)), (previous, ())):
            start = len(proxy.routes)
            current = json.loads(invoke("claim-next", *flags, binary=binary, actor=2, extra_env=bound_env))
            assert len(proxy.routes) > start, "bound read did not reach the signed host"
            assert current["generation"] == claim["generation"] and current["claim_id"] == claim["claim_id"]
            assert current["task"]["id"] == "ticket" and "token" not in current
            if flags:
                assert current["execution_brief"]["payload"]["revision"] == claim["revision"]
            else:
                assert "execution_brief" not in current and "context" in current
            assert path.read_bytes() == binding
        assert all(method == "GET" for (method, _), _ in proxy.routes), proxy.routes
        assert read("learn", "read", "idea", actor=2) == approved
        print("Previous, current and restored CLI read one binding and retained the published memory")
    for flags, anchor in (((), "ticket"), (("--current-ticket",), "ticket"), (("--current-phase",), "delivery")):
        proxy.routes.clear()
        assert anchor in {item["id"] for item in read("knowledge", *flags, actor=2, extra_env=bound_env)["items"]}
        assert proxy.routes == [(('POST', f"/projects/{PROJECT}/search"), 200)]
    record = read("learn", "record", "bound", "Current ticket observation.", actor=2, extra_env=bound_env)
    assert record["scope"]["tickets"] == ["ticket"] and record["disposition"] == "suggested"
    assert read("learn", "help", "--current-phase", actor=2, extra_env=bound_env)["scope"]["phases"] == ["delivery"]
    path.write_text(json.dumps(bound | {"generation": "f" * 64}))
    assert "409" in invoke("knowledge", "--current-phase", actor=2, extra_env=bound_env, code=1)
    for flags in ((), ("--current-ticket",), ("--current-phase",)):
        error = invoke("knowledge", *flags, code=2)
        assert "no current turn binding" in error and "--project-wide" not in error
    for label, value, detail in (("empty", "", "empty value"), ("stdin", "-", "'-'")):
        invalid_env = {"TIXOLOGY_TURN_BINDING": value}
        record_id = f"invalid-binding-{label}"
        for flags in ((), ("--current-ticket",), ("--current-phase",)):
            proxy.routes.clear()
            for args, project_wide in (
                (("learn", "help"), True), (("knowledge",), False),
                (("learn", "record", record_id, "A binding is required.", "--publish"), True),
            ):
                error = invoke(*args, *flags, extra_env=invalid_env, code=2)
                assert "invalid TIXOLOGY_TURN_BINDING" in error and detail in error, error
                assert ("--project-wide" in error) == project_wide
            assert not proxy.routes, proxy.routes
        assert "404" in invoke("learn", "read", record_id, code=1)
        ticket = read("learn", "record", record_id, "Ticket evidence.", "--ticket", "ticket", extra_env=invalid_env)
        assert ticket["scope"]["tickets"] == ["ticket"]
        phase = read("learn", "help", "--phase", "delivery", extra_env=invalid_env)
        assert phase["scope"]["phases"] == ["delivery"]
        project = read("learn", "record", f"project-{label}", "Project evidence.", "--project-wide", extra_env=invalid_env)
        assert project["scope"] == {"project": PROJECT}
        assert read("learn", "help", "--project-wide", extra_env=invalid_env)["scope"] == {"project": PROJECT}
    for flag in ("--current-ticket", "--current-phase"):
        proxy.routes.clear()
        error = invoke("learn", "help", flag, code=2)
        assert "no current turn binding" in error and "--project-wide" in error
        error = invoke("learn", "record", "missing-current", "A binding is required.", flag, code=2)
        assert "no current turn binding" in error and "--project-wide" in error
        assert not proxy.routes, proxy.routes
    assert read("learn", "help")["scope"] == {"project": PROJECT}
    assert read("learn", "record", "unbound", "Project evidence.")["scope"] == {"project": PROJECT}

    assert read("learn", "activate-version", "cli", "v1")["version"] == "v1"
    for track, flag in (("brief-track", "--brief"), ("evidence-track", "--evidence")):
        assert invoke("learn", "activate-version", track, "v1", flag) == ""
        assert read("learn", "version", track)["version"] == "v1"
    assert "409" in invoke("learn", "activate-version", "cli", "v2", "--expected-version", "v0", code=1)
    assert read("learn", "version", "cli")["version"] == "v1"
    proxy.drop.add(("POST", f"/projects/{PROJECT}/memory-versions/cli"))
    assert "tix learn version cli" in invoke("learn", "activate-version", "cli", "v2", "--expected-version", "v1", code=3)
    assert read("learn", "version", "cli")["version"] == "v2"

    lost_route = f"/projects/{PROJECT}/memory/lost"
    proxy.drop.add(("POST", lost_route))
    proxy.routes.clear()
    lost = read("learn", "record", "lost", "Quartz committed before the response was lost.", "--ticket", "ticket", "--publish")
    assert lost["id"] == "lost" and proxy.routes == [(('POST', lost_route), 201), (('GET', lost_route), 200)]
    lost_change = f"/projects/{PROJECT}/memory/output/challenge"
    proxy.drop.add(("POST", lost_change))
    proxy.routes.clear()
    challenge = ("learn", "challenge", "output", "--expected-sequence", "0", "--evidence", EVIDENCE)
    recovered = read(*challenge)
    assert proxy.routes == [(('POST', lost_change), 200), (('GET', f"/projects/{PROJECT}/memory/output/receipt/1"), 200)]
    assert read("learn", "receipt", "output", "1") == recovered and recovered["evidence"] == [EVIDENCE]
    assert read("learn", "read", "output")["lifecycle"] == {"sequence": 1, "challenged": True}
    assert "409" in invoke(*challenge, code=1)
    proxy.drop.add(("POST", f"/projects/{PROJECT}/memory/output/confirm"))
    assert "tix learn receipt output 2" in invoke("learn", "confirm", "output", "--expected-sequence", "1", "--ttl", "120", code=3)
    assert read("learn", "receipt", "output", "2")["lifetime"]["seconds"] == 120
    proxy.drop.add(("POST", f"/projects/{PROJECT}/memory/output/replace"))
    replaced = read("learn", "replace", "output", "successor", "Replacement result.", "--expected-sequence", "2", "--until-ticket", "ticket")
    assert replaced["sequence"] == 3 and replaced["replacement_id"] == "successor"
    assert "404" in invoke("learn", "read", "output", code=1)
    assert read("learn", "receipt", "output", "3")["replacement_id"] == "successor"
    assert "404" in invoke("learn", "receipt", "output", "3", actor=2, code=1)
    assert read("learn", "read", "successor")["scope"] == receipt["scope"]
    proxy.drop.add(("POST", f"/projects/{PROJECT}/memory/successor/retire"))
    assert read("learn", "retire", "successor", "--expected-sequence", "0")["sequence"] == 1

    with closing(socket.socket()) as offline:
        offline.bind(("127.0.0.1", 0))
        options = {"TIXOLOGY_ORIGIN": f"http://127.0.0.1:{offline.getsockname()[1]}", "TIXOLOGY_RECOVERY_BUDGET_MS": "0"}
        assert "knowledge read unavailable" in invoke("search", "quartz", extra_env=options, code=1)
        assert "request outcome unknown" in invoke("learn", "record", "offline", "Pending result.", "--ticket", "ticket", "--publish", extra_env=options, code=3)

    if profile:
        for i in range(profile):
            read("learn", "record", f"work-{i}", f"Quartz evidence {i}.", "--ticket", "ticket", "--file", FILE)
        started = perf_counter()
        for _ in range(5):
            results = read("knowledge", "--file", FILE, "--limit", "100")
            assert len(results["items"]) == min(100, profile + 2), results
        print(f"memory_records={profile} results={len(results['items'])} reads=5 mean_ms={(perf_counter() - started) * 200:.2f}")
    ticket_listing(invoke, read, send, proxy, profile)
    compact_output(invoke, read, proxy)
    print("Signed knowledge query and lifecycle checks passed")


def compact_output(invoke, read, proxy):
    scope = ("--file", "src/compact.rs")
    body = "Compact fixture observation. " + "First-line overflow. " * 8 + "\nSECOND LINE"
    for i in range(8):
        read("learn", "record", f"compact-{i}", body, "--ticket", "ticket", *scope,
             "--evidence", "test:compact-evidence")
    command = ("knowledge", *scope)
    first = json.loads(invoke(*command, "--fields", "id,kind"))
    assert set(first) == {"items", "resolution", "complete", "truncated", "next_offset"}, first
    assert first["next_offset"] == 5 and first["truncated"]
    ids = [row["id"] for row in first["items"]]
    assert len(ids) == 5 and all(set(row) == {"id", "kind"} for row in first["items"])
    assert invoke(*command, "--ids-only").splitlines() == ids
    second = read(*command, "--offset", str(first["next_offset"]), "--limit", "5")
    assert len(second["items"]) == 3 and not second["truncated"]
    assert ids + [row["id"] for row in second["items"]] == [row["id"] for row in read(*command)["items"]]
    brief = invoke(*command)
    legacy = invoke(*command, "--legacy")
    legacy_same_limit = invoke(*command, "--legacy", "--limit", "5")
    assert "--offset 5" in brief and "SECOND LINE" not in brief and "test:compact-evidence" not in brief
    assert "SECOND LINE" in legacy and "test:compact-evidence" in legacy and len(brief) < len(legacy) / 2
    assert "SECOND LINE" in invoke(*command, "--full", "--limit", "1")
    assert not invoke(*command, "--offset", "8", "--ids-only")
    for offset in ("8", "9"):
        empty_page = read(*command, "--offset", offset)
        assert empty_page["resolution"] == "matched" and not empty_page["items"], empty_page
        assert "No results on this page." in invoke(*command, "--offset", offset)
    assert "field" in invoke(*command, "--fields", "id,id", code=2)
    assert "accepted_at" in invoke("list", "--fields", "id,accepted_at", "--limit", "1")
    assert " ago" in invoke("list", "--limit", "1")
    assert "recorded_at" in invoke("search", "quartz", "--fields", "id,recorded_at", "--limit", "1")
    proxy.legacy_previous_work = True
    try:
        legacy_host = invoke(*command)
        assert "Increase --limit" in legacy_host and "--offset" not in legacy_host
        error = invoke(*command, "--offset", "5", code=1)
        assert "remove --offset and increase --limit" in error, error
        assert len(read(*command, "--limit", "8")["items"]) == 8
    finally:
        proxy.legacy_previous_work = False
    print(f"compact_results=5 brief_bytes={len(brief.encode())} "
          f"legacy_same_limit_bytes={len(legacy_same_limit.encode())} "
          f"legacy_default_results=8 legacy_default_bytes={len(legacy.encode())}")


def ticket_listing(invoke, read, send, proxy, profile):
    branch = "/task/listing/"
    statuses = {
        "a-completed": "completed", "b-open": "open", "c-leased": "claimed",
        "d-blocked": "blocked", "e-held": "held", "f-review": "awaiting_review",
    }
    document = {"ticket_schema_version": 1, "issue_type": "bug",
                "files": [FILE], "discovery": ["fixture source"]}
    worker = invoke("pubkey", actor=2).strip()
    send("POST", "/grants", {"id": "listing-worker", "parent_id": "root-task", "branch": branch,
                             "recipient": worker, "actions": ["read", "claim", "write"]})
    for ticket in statuses:
        send("POST", "/nodes", {"id": ticket, "path": branch + ticket + "/",
                                "title": "Listfixture " + ticket, "document": document})
    send("POST", "/nodes", {"id": "hidden-listing", "path": "/task/listing-other/hidden/",
                            "title": "Listfixture hidden", "document": document})
    send("POST", "/phases", {"id": "listing", "path": branch})
    send("POST", "/phases/listing/accept", {"tasks": list(statuses)})
    send("POST", "/edges", {"from_id": "d-blocked", "to_id": "b-open", "kind": "depends_on"})

    def claim(ticket):
        return send("POST", f"/tasks/{ticket}/claim", {"lease_seconds": 120}, actor=2)

    lease = claim("a-completed")
    send("POST", "/tasks/a-completed/complete", {"token": lease["token"]}, actor=2)
    claim("c-leased")
    for ticket, action, fields in (
        ("e-held", "hold", {"next_owner": worker}),
        ("f-review", "submit", {"artifact_head": REVISION}),
    ):
        lease = claim(ticket)
        send("POST", f"/tasks/{ticket}/detached-review/{action}", {
            **{key: lease[key] for key in ("revision", "token", "claim_id", "generation")},
            "operation_id": f"listing-{action}", "evidence": EVIDENCE, **fields,
        }, actor=2)

    def ids(page, key="items"):
        return [item["id"] for item in page[key]]

    expected = list(statuses)[1:]
    for command, field, endpoint in (
        (("list", "--text", "Listfixture"), "items", "tasks/list"),
        (("search", "Listfixture"), "hits", "search"),
    ):
        proxy.routes.clear()
        proxy.responses.clear()
        proxy.observe = True
        try:
            response = read(*command, actor=2)
        finally:
            proxy.observe = False
        assert proxy.routes == [(("POST", f"/projects/{PROJECT}/{endpoint}"), 200)]
        assert proxy.responses == [response]
        assert response["total"] == len(expected) and ids(response, field) == expected, response
        assert ids(read(*command, "--completed-only", actor=2), field) == ["a-completed"]
        assert ids(read(*command, "--include-completed", actor=2), field) == list(statuses)

    assert {row["id"]: row["status"] for row in
            read("list", "--phase", "listing", actor=2)["items"]} == {
                ticket: statuses[ticket] for ticket in expected
            }
    assert ids(read("list", "--phase", "listing", "--owner", "me", "--status", "claimed",
                    "--type", "bug", "--file", FILE, "--discovery", "fixture source",
                    "--newer-than-seconds", "300", "--text", "Listfixture", actor=2)) == ["c-leased"]
    assert ids(read("list", "--blocker", "b-open", "--status", "blocked", actor=2)) == ["d-blocked"]
    assert ids(read("list", "--review", "held", actor=2)) == ["e-held"]
    assert ids(read("list", "--review", "awaiting-review", actor=2)) == ["f-review"]
    assert ids(read("list", "--status", "completed", actor=2)) == ["a-completed"]
    assert read("list", "--path", "/task/public/", actor=2)["total"] == 1
    filters = ("list", "--text", "Listfixture", "--limit", "2")
    first = read(*filters, actor=2)
    assert first["total"] == 5 and ids(first) == expected[:2]
    second = read(*filters, "--cursor", first["next_cursor"], actor=2)
    assert second["total"] == 5 and ids(second) == expected[2:4]
    last = read(*filters, "--cursor", second["next_cursor"], actor=2)
    assert last["total"] == 5 and ids(last) == expected[4:] and last["next_cursor"] is None
    assert "400" in invoke(*filters, "--cursor", first["next_cursor"], "--status", "claimed",
                           actor=2, code=1)

    if profile:
        for i in range(profile):
            ticket = f"profile-list-{i:04}"
            send("POST", "/nodes", {"id": ticket, "path": branch + ticket + "/",
                                    "title": "Listfixture profile", "document": document})
        for limit in (20, 100):
            start = perf_counter()
            for _ in range(5):
                page = read("list", "--file", FILE, "--text", "Listfixture",
                            "--limit", str(limit), actor=2)
                assert page["total"] == profile + 5
                assert len(page["items"]) == min(limit, profile + 5)
            print(f"list rows={profile + 5} limit={limit} reads=5 mean_ms={(perf_counter() - start) * 200:.2f}")

    # A live list cursor can outlast the last matching row on its next page.
    cursor_tasks = ("page-first", "page-last")
    for ticket in cursor_tasks:
        send("POST", "/nodes", {"id": ticket, "path": branch + ticket + "/",
                                "title": "Cursorfixture " + ticket, "document": document})
    command = ("list", "--text", "Cursorfixture", "--limit", "1", "--status", "open")
    page = read(*command, actor=2)
    assert page["total"] == 2 and ids(page) == list(cursor_tasks[:1])
    send("PUT", f"/nodes/{cursor_tasks[1]}", {"expected_version": 1, "title": "Other fixture"})
    continuation = (*command, "--cursor", page["next_cursor"])
    tail = read(*continuation, actor=2)
    assert tail == {"total": 1, "items": [], "next_cursor": None}
    assert invoke(*continuation, actor=2) == "No results on this page.\n"
    assert invoke("list", "--text", "NoSuchCursorfixture", actor=2) == "No readable results matched.\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("native", "workerd"), required=True)
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--previous-cli", type=Path, help="Released CLI without execution-brief-v1")
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--profile", type=int, default=0)
    args = parser.parse_args()
    cli = args.cli
    if cli is None:
        build = subprocess.run(["cargo", "build", "--locked", "--manifest-path", ROOT / "crates/cli/Cargo.toml",
                                "--bin", "tixology", "--message-format=json"], check=True, stdout=subprocess.PIPE)
        [cli] = [Path(item["executable"]) for item in map(json.loads, build.stdout.splitlines())
                 if item.get("executable") and item["target"]["name"] == "tixology"]
    with TemporaryDirectory(prefix="ak12-cli-") as directory, relay() as (proxy, origin):
        root = Path(directory)
        host = (native(root / "server", executable=args.native, advertised_origin=origin) if args.host == "native"
                else suite_worker()(root / "server", config=args.worker_config, advertised_origin=origin))
        with host as proxy.upstream:
            exercise(cli.resolve(), origin, root, args.profile, proxy, args.previous_cli)


if __name__ == "__main__":
    main()
