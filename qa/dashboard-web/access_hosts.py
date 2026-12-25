"""Check the actual browser shell with signed disposable native and workerd hosts."""

import argparse
from contextlib import closing, contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from queue import Queue
import secrets
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from time import perf_counter
from urllib.parse import urlencode, urlsplit

from dashboard_invitation_hosts import find_project_database
from qualify import CHROME, stop_browser
from run import native, suite_worker
from signing import OPERATOR, SECRET

HERE = Path(__file__).resolve().parent
PROJECT = "dashboard-access-test"
OTHER = "dashboard-other"
SCOPE = "/task/example/"
MARKER = "protected synthetic release"
CSP = ("default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; "
       "connect-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; "
       "frame-ancestors 'none'")


@contextmanager
def gateway(assets, signer):
    public = secrets.token_hex(16)
    results = Queue()
    media = {
        "dashboard.css": "text/css",
        "dashboard.mjs": "text/javascript",
        "explorer.mjs": "text/javascript",
        "platform.mjs": "text/javascript",
        "status.mjs": "text/javascript",
        "session.mjs": "text/javascript",
        "selection.mjs": "text/javascript",
        "client-worker.mjs": "text/javascript",
        "auth.js": "text/javascript",
        "auth_bg.wasm": "application/wasm",
        "graph.js": "text/javascript",
        "graph_bg.wasm": "application/wasm",
        "platform.js": "text/javascript",
        "platform_bg.wasm": "application/wasm",
        "status.js": "text/javascript",
        "status_bg.wasm": "application/wasm",
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def respond(self, status, payload=b"", content_type="application/json"):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", CSP)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)

        def do_HEAD(self):
            self.public_asset()

        def do_GET(self):
            self.public_asset()

        def public_asset(self):
            if self.path == getattr(self.server, "launch_path", None):
                self.send_response(302)
                self.send_header("Cache-Control", "no-store")
                self.send_header("Location", self.server.launch_link)
                self.server.launch_path = self.server.launch_link = None
                self.end_headers()
                return
            if self.path == "/dashboard/":
                page = (self.server.assets/"index.html").read_bytes()
                if self.server.scenario:
                    fixture = (f'<meta name="qualification" content="{public}" '
                               f'data-case="{self.server.scenario}">'
                               '<script type="module" src="/_qualification.mjs"></script>')
                    page = page.replace(b"</head>", fixture.encode() + b"</head>")
                    if self.server.scenario in ("hidden-return", "prerender-return"):
                        page = page.replace(b"<title>", b'<script src="/_qualification-visibility.js"></script><title>')
                return self.respond(200, page, "text/html")
            if self.path == "/_qualification.mjs":
                return self.respond(200, (HERE/"access-browser.mjs").read_bytes(), "text/javascript")
            if self.path == "/_qualification-visibility.js":
                initial = json.dumps({"hidden": self.server.scenario == "hidden-return",
                                      "prerendering": self.server.scenario == "prerender-return"}).encode()
                return self.respond(200, b"globalThis.fixtureVisibility = " + initial + b""";
                    for (const key of ["hidden", "prerendering"]) {
                        Object.defineProperty(document, key, {get: () => fixtureVisibility[key]});
                    }
                """, "text/javascript")
            name = self.path.removeprefix("/dashboard/")
            if self.path.startswith("/dashboard/") and name in media:
                self.server.loaded.append(name)
                content = (self.server.assets/name).read_bytes()
                if self.server.scenario == "blocked-storage" and name == "client-worker.mjs":
                    content = b'Object.defineProperty(globalThis, "indexedDB", {get(){throw new Error("disabled")}});\n' + content
                return self.respond(200, content, media[name])
            return self.respond(404)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 2048:
                return self.respond(400)
            payload = self.rfile.read(length)
            if self.path == "/_qualification":
                return self.control(payload)
            project, separator, action = self.path.removeprefix("/projects/").partition("/dashboard/")
            if self.path.startswith(f"/projects/{PROJECT}/imports/"):
                return self.relay(PROJECT, self.path.split("/imports/", 1)[1], payload)
            if not self.path.startswith("/projects/") or not separator or project not in (PROJECT,OTHER):
                return self.respond(404)
            return self.relay(project, action, payload)

        def control(self, payload):
            if self.headers.get("X-Fixture") != public:
                return self.respond(403)
            event = json.loads(payload)
            if event["action"] == "result":
                results.put(event["result"])
            elif event["action"] == "browser-idle":
                expected = event["result"]
                if len(self.server.calls) != expected or (expected == 0 and "auth_bg.wasm" in self.server.loaded):
                    return self.respond(409)
            elif event["action"] == "approve":
                self.server.grant = admin("POST", PROJECT, "/dashboard/invitations/approve", {
                    "invitation_id":self.server.paired["invitation_id"],
                    "browser_key":self.server.paired["browser_key"],
                })["grant_id"]
                self.server.approved_key = self.server.paired["browser_key"]
                if self.server.scenario == "explore":
                    admin("POST", PROJECT, "/grants", {
                        "id":"explorer", "parent_id":"root-spec", "branch":"/spec/demo/",
                        "recipient":self.server.approved_key, "actions":["read"], "delegable":False,
                    }, 201)
            else:
                return self.respond(400)
            return self.respond(204)

        def relay(self, project, action, payload):
            self.server.calls.append(action)
            headers = {"Content-Type":"application/json"}
            if authorization := self.headers.get("Authorization"):
                headers["Authorization"] = authorization
            with closing(http.client.HTTPConnection(self.server.upstream, timeout=10)) as conn:
                conn.request("POST", self.path, payload, headers)
                upstream = conn.getresponse()
                status, result = upstream.status, upstream.read()
                if action.startswith("rdf-"):
                    self.server.rdf_bytes += len(result)
                    assert b"private-label" not in result
                else:
                    assert upstream.getheader("Cache-Control") == "no-store"
                    assert upstream.getheader("Referrer-Policy") == "no-referrer"
            if status == 200 and project == PROJECT:
                if action == "rdf-retrieval/find" and json.loads(payload).get("query") == "urn:item:123":
                    assert b"urn:item:123" in result
                    admin("POST", PROJECT, f"/grants/{self.server.grant}/revoke")
                    self.server.rdf_revoked = True
                if action == "invitations/pair":
                    self.server.paired = json.loads(result)
                if action == "access":
                    self.server.access_key = json.loads(result)["browser_key"]
                if action == "read" and self.server.scenario == "inflight":
                    assert MARKER.encode() in result
                    admin("POST", PROJECT, f"/grants/{self.server.grant}/revoke")
                    self.server.revoked_during_read = True
            return self.respond(status, result)

    with ThreadingHTTPServer(("127.0.0.1",0), Handler) as server:
        origin = f"http://127.0.0.1:{server.server_port}"
        server.assets = assets
        server.upstream = None
        server.scenario = None
        server.calls = []
        server.loaded = []
        server.revoked_during_read = False
        server.rdf_bytes = 0
        def admin(method, project, route, body=None, expected=200):
            path = f"/projects/{project}{route}"
            payload = None if body is None else json.dumps(body).encode()
            auth = subprocess.check_output([signer,"sign",method,origin+path], input=payload or b"",
                env={"TIXOLOGY_SECRET_KEY":SECRET},timeout=10).decode().strip()
            with closing(http.client.HTTPConnection(server.upstream,timeout=10)) as conn:
                conn.request(method,path,payload,{"Authorization":auth,"Content-Type":"application/json"})
                response = conn.getresponse()
                result = response.read()
                assert response.status == expected, (route,response.status)
                return json.loads(result)

        thread = Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            yield server, origin, results, admin
        finally:
            server.shutdown()
            thread.join()


def visit(fixture, profile, scenario, invitation=None, *, origin_override=None, project=PROJECT, hash_override=None):
    server, origin, results, _ = fixture
    server.scenario = scenario
    server.calls.clear()
    server.loaded.clear()
    link = origin + "/dashboard/"
    if invitation:
        link += "#" + urlencode({
            "origin": origin_override or origin, "project":project,
            "invitation_id":invitation["invitation_id"], "secret":invitation["secret"],
        })
        # Keep the synthetic fragment out of browser process arguments.
        server.launch_path = "/_launch/" + secrets.token_hex(16)
        server.launch_link = link
        link = origin + server.launch_path
    elif hash_override:
        link += hash_override
    profile.mkdir(exist_ok=True)
    params = [
        CHROME, "--headless=new", f"--user-data-dir={profile}", "--use-mock-keychain",
        "--disable-background-networking", "--disable-component-update", "--no-proxy-server",
        "--disable-default-apps", "--disable-extensions", "--disable-popup-blocking", "--no-first-run",
        link,
    ]
    start = perf_counter()
    with subprocess.Popen(params, start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          env={"PATH":os.environ["PATH"],"HOME":str(profile.parent)}) as process:
        try:
            result = results.get(timeout=22)
        finally:
            stop_browser(process)
    assert result["scenario"] == scenario and result["ok"], result
    if scenario == "explore":
        assert server.rdf_revoked and result["searchMs"] > 0
        print(f'first_page_frame_ms={result["searchMs"]}',flush=True)
    elif scenario in ("guest","wrong-origin"):
        assert server.calls == [] and "auth_bg.wasm" not in server.loaded
        assert "status_bg.wasm" not in server.loaded
    elif scenario in ("wrong-project","expired-link","consumed-link"):
        assert server.calls == ["invitations/preview"], server.calls
    elif scenario == "switch-key":
        assert server.calls == ["invitations/preview"], server.calls
    elif scenario in ("pair","recover","expiry"):
        assert server.calls[:5] == ["invitations/preview","invitations/pair","access","read","access"], server.calls
    elif scenario in ("return","logout","inflight"):
        assert server.calls[:3] == ["access","read","access"], server.calls
    assert "graph_bg.wasm" not in server.loaded
    if scenario == "platform":
        assert "platform_bg.wasm" in server.loaded, server.loaded
    else:
        assert "platform_bg.wasm" not in server.loaded, server.loaded
    return round((perf_counter()-start)*1000)


def exercise(host, state, assets, signer):
    with gateway(assets, signer) as fixture:
        server, origin, _, admin = fixture
        def connect(address):
            server.upstream = urlsplit(address).netloc

        def issue(seconds=None):
            body = {"scope":SCOPE}
            if seconds is not None:
                body["grant_seconds"] = seconds
            return admin("POST", PROJECT, "/dashboard/invitations/issue", body, 201)

        with host(state/"host", advertised_origin=origin) as address:
            connect(address)
            for project in (PROJECT,OTHER):
                admin("POST",project,"/bootstrap",{"recipient":OPERATOR},201)
            for id,path,title in [("selected",SCOPE,"Example"),("child",SCOPE+"child/",MARKER),
                                  ("outside","/task/other/","hidden synthetic material")]:
                admin("POST",PROJECT,"/nodes",{"id":id,"path":path,"title":title},201)
            expired = issue()

        database = find_project_database(state/"host",expired["invitation_id"])
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("UPDATE dashboard_invitations SET issued_at=issued_at-1200,expires_at=expires_at-1200 "
                       "WHERE id=?", (expired["invitation_id"],))

        with host(state/"host", advertised_origin=origin) as address:
            connect(address)
            start = issue()
            visit(fixture,state/"guest","guest")
            visit(fixture,state/"guest","wrong-origin",start,origin_override="https://wrong.invalid")
            visit(fixture,state/"guest","wrong-project",start,project=OTHER)
            visit(fixture,state/"guest","expired-link",expired)
            visit(fixture,state/"changed","switch-key",start)
            pair_ms = visit(fixture,state/"reader","pair",start)
            original = server.approved_key
            visit(fixture,state/"guest","consumed-link",start)
            return_ms = visit(fixture,state/"reader","return")
            assert server.access_key == original
            visit(fixture,state/"reader","hidden-return")
            visit(fixture,state/"reader","prerender-return")
            visit(fixture,state/"reader","logout")
            visit(fixture,state/"reader","inflight")
            assert server.revoked_during_read
            visit(fixture,state/"reader","forget")
            visit(fixture,state/"reader","recover",issue())
            assert server.approved_key != original
            visit(fixture,state/"expiring","expiry",issue(8))
            root = f"urn:tixology:node:{PROJECT}:child"
            for source, triples in [
                ("specification", ["<urn:peer> <urn:see> <urn:memo> .",
                    '<urn:memo> <urn:label> "Publication guide" .']),
                ("history", ["<urn:memo> <urn:see> <urn:peer> .", f"<urn:memo> <urn:see> <{root}> ."] +
                    [f'<urn:item:{i:03}> <urn:label> "Queue item" .' for i in range(300)]),
                ("private", ['<urn:hidden> <urn:label> "private-label" .']),
            ]:
                admin("POST", PROJECT, "/imports", {
                    "destination":"/spec/hidden/" if source == "private" else "/spec/demo/",
                    "source":source, "format":"turtle", "policy":"trust_import",
                    "content":"\n".join(triples),
                })
            elapsed = visit(fixture,state/"explore","explore",issue())
            for action in ["rdf-retrieval/find","rdf-retrieval/follow","rdf-retrieval/explain","rdf-neighborhood"]:
                assert action in server.calls, (action,server.calls)
            print(f"explorer_ms={elapsed} response_bytes={server.rdf_bytes}",flush=True)
            platform_elapsed = visit(fixture, state/"platform", "platform", issue())
            print(f"platform_ms={platform_elapsed}", flush=True)
            # Seed rich status dashboard scenario (phase-a + all 7 states + out-of-scope blocker).
            admin("POST", PROJECT, "/phases", {"id": "phase-a", "path": SCOPE + "phase-a/"}, 201)
            admin("POST", PROJECT, "/phases/authority", {"grant": "root-task"}, 201)
            admin("POST", PROJECT, "/nodes", {
                "id": "ext-blocker", "path": "/task/other/ext-blocker/",
                "title": "SUPER SECRET OUTSIDE BLOCKER",
                "document": {"ticket_schema_version": 1, "issue_type": "task", "description": "top secret"},
            }, 201)
            seeded = [
                ("st-ready", "ready/", "Ready work", 200, "Ready to start"),
                ("st-claimed", "claimed/", "Claimed work", 190, "In active build"),
                ("st-awaiting", "awaiting/", "Awaiting review work", 180, "Ready for review"),
                ("st-reviewing", "reviewing/", "Reviewing work", 170, "Under review"),
                ("st-held", "held/", "Held work", 160, "Paused pending input"),
                ("st-blocked", "blocked/", "Blocked work", 150, "Blocked externally"),
                ("st-deferred", "deferred/", "Deferred work", 140, "Deferred later"),
            ]
            for tid, suffix, title, prio, desc in seeded:
                admin("POST", PROJECT, "/nodes", {
                    "id": tid, "path": SCOPE + "phase-a/" + suffix, "title": title, "priority": prio,
                    "document": {
                        "ticket_schema_version": 1, "issue_type": "task",
                        "description": desc, "acceptance_criteria": ["Criterion one"],
                    },
                }, 201)
            admin("POST", PROJECT, "/phases/phase-a/accept", {"tasks": [row[0] for row in seeded]}, 200)
            admin("POST", PROJECT, "/edges", {"from_id": "st-blocked", "to_id": "ext-blocker", "kind": "depends_on"}, 201)
            admin("POST", PROJECT, "/tasks/st-deferred/defer", {
                "until": 2_100_000_000, "operation_key": "def-st", "expected_sequence": 0, "reason": "Waiting on vendor",
            }, 200)
            c_lease = admin("POST", PROJECT, "/tasks/st-claimed/claim", {"lease_seconds": 900}, 200)
            admin("POST", PROJECT, "/tasks/st-claimed/turn", {
                "token": c_lease["token"], "claim": c_lease["claim_id"],
                "turn_id": "t1", "comment": "Implementing feature",
            }, 200)
            a_lease = admin("POST", PROJECT, "/tasks/st-awaiting/claim", {"lease_seconds": 900}, 200)
            admin("POST", PROJECT, "/tasks/st-awaiting/detached-review/submit", {
                "token": a_lease["token"], "claim_id": a_lease["claim_id"],
                "generation": a_lease["generation"], "revision": a_lease["revision"],
                "operation_id": "sub-st-a", "artifact_head": "a" * 40, "evidence": "Submitted",
            }, 200)
            rev_key = subprocess.check_output([signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": f"{3:064x}"}, timeout=10).decode().strip()
            admin("POST", PROJECT, "/grants", {
                "id": "st-rev", "parent_id": "root-task", "recipient": rev_key,
                "branch": SCOPE, "actions": ["read", "approve"], "delegable": False,
            }, 201)
            r_lease = admin("POST", PROJECT, "/tasks/st-reviewing/claim", {"lease_seconds": 900}, 200)
            admin("POST", PROJECT, "/tasks/st-reviewing/detached-review/submit", {
                "token": r_lease["token"], "claim_id": r_lease["claim_id"],
                "generation": r_lease["generation"], "revision": r_lease["revision"],
                "operation_id": "sub-st-r", "artifact_head": "b" * 40, "evidence": "Review me",
            }, 200)
            path_acq = f"/projects/{PROJECT}/tasks/st-reviewing/detached-review/acquire"
            payload_acq = json.dumps({"handoff_operation_id": "sub-st-r", "operation_id": "acq-st-r", "lease_seconds": 900}).encode()
            auth_acq = subprocess.check_output([signer, "sign", "POST", origin + path_acq], input=payload_acq,
                                               env={"TIXOLOGY_SECRET_KEY": f"{3:064x}"}, timeout=10).decode().strip()
            with closing(http.client.HTTPConnection(server.upstream, timeout=10)) as conn:
                conn.request("POST", path_acq, payload_acq, {"Authorization": auth_acq, "Content-Type": "application/json"})
                assert conn.getresponse().status == 200
            h_lease = admin("POST", PROJECT, "/tasks/st-held/claim", {"lease_seconds": 900}, 200)
            admin("POST", PROJECT, "/tasks/st-held/detached-review/hold", {
                "token": h_lease["token"], "claim_id": h_lease["claim_id"],
                "generation": h_lease["generation"], "revision": h_lease["revision"],
                "operation_id": "hold-st", "next_owner": OPERATOR, "evidence": "Hold rationale",
            }, 200)
            status_elapsed = visit(fixture, state/"status", "status", issue())
            assert "status_bg.wasm" in server.loaded, server.loaded
            dl_ok = visit(fixture, state/"status", "status-deep-link", hash_override="#view=task&id=st-claimed")
            dl_denied = visit(fixture, state/"status", "status-deep-link-denied", hash_override="#view=task&id=ext-blocker")
            print(f"status_ms={status_elapsed} deep_link_ms={dl_ok} denied_ms={dl_denied}", flush=True)
    print(f"browser scenarios=20 pair_ms={pair_ms} return_ms={return_ms}",flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets",required=True,type=Path)
    parser.add_argument("--signer",required=True,type=Path)
    parser.add_argument("--native",required=True,type=Path)
    parser.add_argument("--host",choices=("native","workerd"),required=True)
    args = parser.parse_args()
    if args.host == "native":
        def host(state, **kwargs):
            return native(state,executable=args.native,**kwargs)
    else:
        host = suite_worker()
    with TemporaryDirectory(prefix="tix-dashboard-access-") as scratch:
        exercise(host,Path(scratch).resolve(),args.assets,args.signer)


if __name__ == "__main__":
    main()
