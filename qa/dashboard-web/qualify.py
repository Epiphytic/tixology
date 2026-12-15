"""Run a browser-key proof with synthetic tickets and loopback listeners only."""

import argparse
from contextlib import closing, contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from queue import Queue
import re
import secrets
import signal
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import urlsplit

from run import native
from signing import OPERATOR, SECRET

HERE = Path(__file__).resolve().parent
PROJECT = "/projects/dashboard-browser-proof"
NODE = PROJECT + "/nodes/synthetic"
MARKER = "synthetic protected title"
CHROME = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
FIREFOX = Path("/Applications/Firefox.app/Contents/MacOS/firefox")
PAGE = b"""<!doctype html><meta charset=utf-8><title>Dashboard key proof</title>
<script type=module src="/proof.mjs"></script>"""
GOLDEN = HERE.parents[1] / "crates/ontology/tests/fixtures/browser-phase.json"



@contextmanager
def fixture(assets):
    results = Queue()
    public = secrets.token_hex(16)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def respond(self, status, data=b"", content_type="application/json"):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            target = urlsplit(self.path)
            path = target.path
            if path == "/launch" and self.server.redirect:
                self.send_response(302)
                self.send_header("Location", self.server.redirect + "/?" + target.query)
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                self.end_headers()
                return
            if path == "/":
                return self.respond(200, PAGE, "text/html")
            if path == "/proof.mjs":
                script = HERE / "proof.mjs"
                return self.respond(200, script.read_bytes(), "text/javascript")
            if path == "/storage-denied-worker.mjs":
                # Exercise an exception from the worker's browser storage API.
                script = (b'import "/client-worker.mjs";'
                          b'Object.defineProperty(globalThis, "indexedDB", {get() {'
                          b'throw new DOMException("Fixture storage denied", "SecurityError"); }});')
                return self.respond(200, script, "text/javascript")
            files = {
                "/client-worker.mjs": assets / "client-worker.mjs",
                "/auth.js": assets / "auth.js",
                "/auth_bg.wasm": assets / "auth_bg.wasm",
                "/graph.js": assets / "graph.js",
                "/graph_bg.wasm": assets / "graph_bg.wasm",
                "/golden-graph.json": GOLDEN,
            }
            if path in files:
                self.server.assets.append(path)
                media = ("application/wasm" if path.endswith(".wasm") else "application/json"
                         if path.endswith(".json") else "text/javascript")
                return self.respond(200, files[path].read_bytes(), media)
            if self.path in (NODE, PROJECT + "/nodes/sibling") and self.server.upstream:
                return self.relay("GET")
            return self.respond(404)

        def do_POST(self):
            size = int(self.headers.get("Content-Length", "0"))
            if self.path == PROJECT + "/tasks/list" and self.server.upstream and 0 < size < 4096:
                return self.relay("POST", self.rfile.read(size))
            if self.path == "/result/" + public and 0 < size < 4096:
                results.put(json.loads(self.rfile.read(size)))
                return self.respond(204)
            return self.respond(404)

        def relay(self, method, body=None):
            headers = {"Content-Type": "application/json"}
            if authorization := self.headers.get("Authorization"):
                headers["Authorization"] = authorization
            with closing(http.client.HTTPConnection(self.server.upstream, timeout=5)) as con:
                con.request(method, self.path, body, headers)
                response = con.getresponse()
                return self.respond(response.status, response.read())

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.upstream = None
        server.redirect = None
        server.assets = []
        origin = f"http://127.0.0.1:{server.server_port}"
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server, origin, public, results
        finally:
            server.shutdown()
            thread.join()


def stop_browser(process):
    if process.poll() is not None:
        return
    os.killpg(process.pid, signal.SIGTERM)
    try:
        process.wait(timeout=8)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=5)


def visit(engine, binary, profile, page, case, expected, launcher=None, *, private=False):
    _, origin, public, results = page
    start = f"{origin}/"
    if launcher:
        launcher[0].redirect = origin
        start = launcher[1] + "/launch"
    url = f"{start}?result={public}&case={case}"
    if engine == "chrome":
        options = [
            "--headless=new", f"--user-data-dir={profile}", "--use-mock-keychain",
            "--disable-background-networking", "--disable-component-update", "--no-proxy-server",
            "--disable-default-apps", "--disable-extensions", "--disable-popup-blocking", "--no-first-run",
        ]
    else:
        (profile / "user.js").write_text('user_pref("dom.disable_open_during_load", false);\n')
        options = ["--headless", "--no-remote", "--profile", str(profile)]
    if private:
        options.append("--incognito" if engine == "chrome" else "--private-window")
    with subprocess.Popen(
        [binary, *options, url], start_new_session=True,
        env={"PATH": os.environ["PATH"], "HOME": str(profile.parent)},
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ) as process:
        try:
            result = results.get(timeout=20)
        finally:
            stop_browser(process)
    assert result.get("case") == case and "error" not in result, result
    assert {key: result.get(key) for key in expected} == expected, (case, result)
    return result


def exercise(args, engine, binary):
    with TemporaryDirectory(prefix="tix-browser-key-") as tmp, fixture(args.assets) as stable:
        with fixture(args.assets) as other:
            server, origin, _, _ = stable
            local_env = {"PATH": os.environ["PATH"]}
            with native(Path(tmp) / "sqlite", executable=args.native, environment=local_env,
                        advertised_origin=origin) as address:
                server.upstream = urlsplit(address).netloc

                # Admin signatures name the advertised browser origin. This fixture
                # exposes the two signed reads only, so sign for that origin and
                # send the admin request to the private fixture listener.
                def admin(method, path, body=None, expected=200):
                    route = PROJECT + path
                    payload = None if body is None else json.dumps(body).encode()
                    auth = subprocess.check_output(
                        [args.signer, "sign", method, origin + route],
                        input=payload or b"", env={"TIXOLOGY_SECRET_KEY": SECRET}, timeout=5,
                    ).decode().strip()
                    headers = {"Authorization": auth, "Content-Type": "application/json"}
                    with closing(http.client.HTTPConnection(server.upstream, timeout=5)) as con:
                        con.request(method, route, payload, headers)
                        response = con.getresponse()
                        response.read()
                    assert response.status == expected, (method, path, response.status)

                admin("POST", "/bootstrap", {"recipient": OPERATOR}, 201)
                admin("POST", "/nodes", {"id": "synthetic", "path": "/task/visible/", "title": MARKER}, 201)
                admin("POST", "/nodes", {"id": "sibling", "path": "/task/sibling/", "title": "synthetic sibling"}, 201)
                profile = Path(tmp) / "profile"
                profile.mkdir()
                result = visit(engine, binary, profile, stable, "new",
                               {"stored": False, "unsigned": 401, "signed": 404, "marker": False},
                               other)
                assert "/graph_bg.wasm" not in server.assets, server.assets
                key = result["key"]
                assert re.fullmatch("[0-9a-f]{64}", key)
                admin("POST", "/grants", {"id": "browser", "parent_id": "root-task", "recipient": key,
                                          "branch": "/task/visible/", "actions": ["read"],
                                          "delegable": False}, 201)
                with fixture(args.assets) as relaunched:
                    assert len({relaunched[1], other[1], stable[1]}) == 3
                    returning = visit(engine, binary, profile, stable, "return",
                                      {"stored": True, "key": key, "signed": 200,
                                       "sibling": 404, "marker": True, "signed_post": 200}, relaunched)
                assert "/graph_bg.wasm" in server.assets, server.assets
                assert returning["graph"] == {
                    "nodes": [{"id": "phase", "path": "/task/phase/", "title": "Synthetic phase"},
                              {"id": "task", "path": "/task/phase/one/", "title": "Synthetic task"}],
                    "edges": [{"task": "phase", "prerequisite": "task"}],
                }, returning
                visit(engine, binary, profile, other, "other-port", {"stored": False})
                fresh = Path(tmp) / "fresh"
                fresh.mkdir()
                visit(engine, binary, fresh, stable, "fresh-profile", {"stored": False})
                admin("POST", "/grants/browser/revoke")
                visit(engine, binary, profile, stable, "revoked",
                      {"stored": True, "key": key, "signed": 404, "marker": False})
                visit(engine, binary, fresh, stable, "lifecycle", {
                    "missing": "missing", "sameKey": True, "exactlyOneNew": True,
                    "validFingerprint": True, "encrypted": True,
                    "loggedOut": True, "reopened": True, "removed": True, "deniedAfterRemoval": True,
                    "requiresEnrollment": True, "changedKey": True, "staleRemovalRefused": True,
                    "deniedAfterClear": True, "cleared": True,
                })
                visit(engine, binary, fresh, stable, "storage-denied", {
                    "state": "unavailable", "guidance": True, "noKey": True, "refused": True,
                })
                visit(engine, binary, profile, stable, "private-enroll",
                      {"state": "ready", "key": True}, private=True)
                visit(engine, binary, profile, stable, "private-restart",
                      {"state": "missing", "key": False}, private=True)
                print(json.dumps({"browser": engine, "tests": 9, "same_key_after_restart": True,
                                  "native_read_ms": returning["read_ms"],
                                  "authorized_startup_ms": returning["startup_ms"]}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--signer", type=Path, required=True)
    parser.add_argument("--assets", type=Path, required=True)
    parser.add_argument("--engine", choices=("chrome", "firefox"), action="append", required=True)
    args = parser.parse_args()
    args.assets = args.assets.resolve(strict=True)
    for engine in args.engine:
        exercise(args, engine, CHROME if engine == "chrome" else FIREFOX)


if __name__ == "__main__":
    main()
