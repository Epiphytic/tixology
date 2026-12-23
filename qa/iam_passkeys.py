"""Run Chrome virtual passkeys against disposable native and workerd hosts.

PYTHONPATH=crates/native/scripts uv run --no-project --with playwright==1.66.1 python -B qa/iam_passkeys.py
"""
import argparse
from functools import partial
from hashlib import sha256
from base64 import b64decode, urlsafe_b64decode
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic
from urllib.parse import urlsplit
import json

from playwright.sync_api import sync_playwright
from run import native, suite_worker
from signing import OPERATOR, authorize, build_signer


@contextmanager
def local_origin(launch, root, *, with_listener=False, drop_reply=None, fail_request=None):
    # Keep the advertised origin fixed across startup and all browser requests.
    class Bridge(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            assert self.headers["Host"] == origin.removeprefix("http://")
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            if fail_request and fail_request(self.path):
                self.send_error(503)
                return
            with closing(HTTPConnection(target.hostname, target.port, timeout=10)) as conn:
                conn.request(self.command, self.path, body, dict(self.headers))
                reply = conn.getresponse()
                data = reply.read()
                if drop_reply and drop_reply(self.path, reply.status):
                    self.close_connection = True
                    return
                self.send_response(reply.status)
                for name, value in reply.getheaders():
                    if name.lower() not in {"connection", "transfer-encoding", "content-length"}:
                        self.send_header(name, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        do_POST = do_GET
        do_PATCH = do_GET
        do_PUT = do_GET
        do_DELETE = do_GET

    with ThreadingHTTPServer(("127.0.0.1", 0), Bridge) as proxy:
        origin = f"http://localhost:{proxy.server_port}"
        with launch(root, cold_root=OPERATOR, advertised_origin=origin) as address:
            target = urlsplit(address)
            thread = Thread(target=proxy.serve_forever, daemon=True)
            thread.start()
            try:
                yield (origin, address) if with_listener else origin
            finally:
                proxy.shutdown()
                thread.join()


def exercise(browser, origin, signer):
    context = browser.new_context()
    try:
        page = context.new_page()
        page.set_default_timeout(10000)
        cdp = context.new_cdp_session(page)
        cdp.send("WebAuthn.enable")
        cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
            "hasUserVerification": True, "isUserVerified": True,
            "automaticPresenceSimulation": True,
        }})
        assert page.goto(origin + "/passkeys").ok
        path = "/v1/passkeys/register/finish"
        api = context.request
        for _ in range(2):
            denied = api.post(origin + "/v1/passkeys/conversations/x/info", data={})
            assert denied.status == 403, denied.status

        def register(body, actor=1, path=path):
            signature = authorize(signer, origin, "POST", path, body, f"{actor:064x}")
            return api.post(origin + path, data=body, headers={
                "Authorization": signature, "Content-Type": "application/json", "Origin": origin,
            }, max_redirects=0)

        ids = set()
        for _ in range(2):
            page.locator("#account").fill(OPERATOR)
            page.locator("#register").click()
            page.locator("#handoff").wait_for(state="visible")
            body = page.locator("#handoff").input_value().encode()
            registration = json.loads(body)
            assert registration["account"] == OPERATOR
            raw = urlsafe_b64decode(registration["credential"]["rawId"] + "==")
            assert page.locator("#fingerprint").inner_text() == sha256(raw).hexdigest()
            assert raw not in ids
            ids.add(raw)
            assert api.post(origin + path, data=body,
                            headers={"Origin": "https://other.invalid"}).status == 403
            assert 400 <= register(body, actor=2).status < 500
            assert register(body).ok
            assert 400 <= register(body).status < 500
            page.reload()

        inventory_path = "/v1/passkeys/inventory"
        inventory_request = json.dumps({"account": OPERATOR}).encode()
        assert register(inventory_request, actor=2, path=inventory_path).status == 403
        inventory = register(inventory_request, path=inventory_path)
        assert inventory.ok
        credentials = inventory.json()["credentials"]
        assert {urlsafe_b64decode(row["credential_id"] + "==") for row in credentials} == ids
        assert all(row["active"] and not row["backup_eligible"] for row in credentials)

        session = origin + "/v1/passkeys/session"
        assert not api.get(session).ok
        selector = page.locator("#remembered-accounts")
        assert selector.locator("option").count() == 1
        page.locator("#account").fill(OPERATOR)
        page.locator("#remember-account").click()
        page.reload()
        assert selector.input_value() == ""
        assert page.locator("#account").input_value() == ""
        selector.select_option(OPERATOR)
        assert page.locator("#account").input_value() == OPERATOR
        with page.expect_response(origin + "/v1/passkeys/login/finish") as response:
            page.locator("#login").click()
        assert response.value.ok
        replay = api.post(response.value.url, data=response.value.request.post_data_buffer,
                          headers={"Content-Type": "application/json"})
        assert replay.status == 403
        assert api.get(session).json()["account"] == OPERATOR
        cookie, = [c for c in context.cookies() if c["name"] == "tix_passkey"]
        assert cookie["httpOnly"] and cookie["sameSite"] == "Strict"
        # Even an explicit copy of the cookie cannot authorize a project write.
        denied = api.post(origin + "/projects/passkey-test/bootstrap",
                          headers={"Cookie": "tix_passkey=" + cookie["value"]},
                          data={"recipient": OPERATOR}, max_redirects=0)
        assert denied.status in (401, 403, 404), denied.status
        with page.expect_response(origin + "/v1/passkeys/logout") as logout:
            page.locator("#logout").click()
        assert logout.value.ok
        assert not api.get(session).ok
        page.locator("#forget-account").click()
        page.reload()
        assert selector.locator("option").count() == 1
        context.add_cookies([cookie])
        assert not api.get(session).ok

        # A fresh login survives an unrelated signer's attempt, but not removal
        # of its credential by the account holder.
        page.locator("#account").fill(OPERATOR)
        with page.expect_response(origin + "/v1/passkeys/login/finish") as fresh:
            page.locator("#login").click()
        assert fresh.value.ok
        used = fresh.value.request.post_data_json["credential"]["id"]
        revoke = "/v1/passkeys/revoke"
        removal = json.dumps({"account": OPERATOR, "credential_id": used}).encode()
        assert register(removal, actor=2, path=revoke).status in (403, 404)
        assert api.get(session).ok
        alternate_context = browser.new_context()
        try:
            alternate_page = alternate_context.new_page()
            alternate_page.set_default_timeout(10000)
            alternate_cdp = alternate_context.new_cdp_session(alternate_page)
            alternate_cdp.send("WebAuthn.enable")
            alternate_cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
                "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
                "hasUserVerification": True, "isUserVerified": True,
                "automaticPresenceSimulation": True,
            }})
            assert alternate_page.goto(origin + "/passkeys").ok
            alternate_page.locator("#account").fill(OPERATOR)
            alternate_page.locator("#register").click()
            alternate_page.locator("#handoff").wait_for(state="visible")
            assert register(alternate_page.locator("#handoff").input_value().encode()).ok
            with alternate_page.expect_response(origin + "/v1/passkeys/login/finish") as alternate:
                alternate_page.locator("#login").click()
            assert alternate.value.ok
            assert alternate.value.request.post_data_json["credential"]["id"] != used
            assert register(removal, path=revoke).ok
            assert alternate_context.request.get(session).ok
        finally:
            alternate_context.close()
        current = register(inventory_request, path=inventory_path).json()["credentials"]
        assert next(row for row in current if row["credential_id"] == used)["active"] is False
        assert not api.get(session).ok

        # Valid local proof from an unenrolled signer must not consume a slot.
        guest = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
        page.locator("#account").fill(guest)
        page.locator("#register").click()
        page.locator("#handoff").wait_for(state="visible")
        request = page.locator("#handoff").input_value().encode()
        assert register(request, actor=2).status in (403, 404)
        assert not api.get(session).ok
    finally:
        context.close()


def exercise_device_session(browser, origin, signer):
    context = browser.new_context()
    try:
        page = context.new_page()
        page.set_default_timeout(10000)
        cdp = context.new_cdp_session(page)
        cdp.send("WebAuthn.enable")
        cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
            "hasUserVerification": True, "isUserVerified": True,
            "automaticPresenceSimulation": True,
            "defaultBackupEligibility": True, "defaultBackupState": True,
        }})
        api = context.request

        def actor_key(actor):
            proof = authorize(signer, origin, "GET", "/v1/deployment", None, f"{actor:064x}")
            return json.loads(b64decode(proof.split()[1]))["pubkey"]

        def sign(path, actor, payload):
            body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
            signature = authorize(signer, origin, "POST", path, body, f"{actor:064x}")
            return api.post(origin + path, data=body, headers={
                "Authorization": signature, "Content-Type": "application/json",
                "Origin": origin,
            }, max_redirects=0)

        owner, device = actor_key(3), actor_key(4)
        assert sign("/v1/deployment/epochs", 1, {"id": "device-owner", "recipient": owner}).ok
        assert sign("/v1/deployment/devices/prepare", 3, {"device": device}).ok
        assert sign("/v1/deployment/devices/prove", 4, {"owner": owner}).ok
        assert sign(f"/v1/deployment/devices/{device}/enroll", 3, {
            "id": "browser-device", "parent_id": "device-owner", "recipient": device,
            "project": "fixture", "branch": "/task/", "actions": ["read"],
        }).ok
        assert page.goto(origin + "/passkeys").ok
        page.locator("#account").fill(device)
        page.locator("#register").click()
        page.locator("#handoff").wait_for(state="visible")
        assert sign("/v1/passkeys/register/finish", 4, page.locator("#handoff").input_value().encode()).ok
        inventory = sign("/v1/passkeys/inventory", 4, {"account": device})
        credential, = inventory.json()["credentials"]
        assert credential["active"] and credential["backup_eligible"] and credential["backup_state"]
        with page.expect_response(origin + "/v1/passkeys/login/finish") as login:
            page.locator("#login").click()
        assert login.value.ok
        assert api.get(origin + "/v1/passkeys/session").ok
        assert sign(f"/v1/deployment/devices/{device}/revoke", 3, {}).ok
        assert api.get(origin + "/v1/passkeys/session").status == 403
        assert sign("/v1/passkeys/inventory", 4, {"account": device}).status == 403
    finally:
        context.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=["sqlite", "workerd"])
    parser.add_argument("--native")
    parser.add_argument("--worker-config")
    args = parser.parse_args()
    signer = build_signer()
    with sync_playwright() as pw, pw.chromium.launch(channel="chrome") as browser:
        for name, host in [("sqlite", native), ("workerd", suite_worker())]:
            if args.host and args.host != name:
                continue
            if name == "sqlite" and args.native:
                host = partial(host, executable=Path(args.native))
            if name == "workerd" and args.worker_config:
                host = partial(host, config=Path(args.worker_config))
            with TemporaryDirectory() as tmp, local_origin(host, Path(tmp)) as origin:
                start = monotonic()
                exercise(browser, origin, signer)
                exercise_device_session(browser, origin, signer)
                print(name, "two registrations, login and logout", round(monotonic()-start, 3), flush=True)
