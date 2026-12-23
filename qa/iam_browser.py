"""Exercise the access request page against disposable SQLite and workerd hosts.

PYTHONPATH=crates/native/scripts uv run --no-project --with playwright==1.66.1 python -B qa/iam_browser.py
"""
import argparse
import base64
from functools import partial
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep, time

from playwright.sync_api import expect, sync_playwright

from iam_passkeys import local_origin
from run import native, suite_worker, worker
from signing import authorize, build_signer

PAGE = "/v1/deployment/request"
REQUESTS = "/v1/deployment/requests"


def signature(signer, origin, method, path, body, actor):
    return authorize(signer, origin, method, path, body, f"{actor:064x}")


def principal(signer, origin, actor):
    header = signature(signer, origin, "GET", PAGE, None, actor)
    return json.loads(base64.b64decode(header.split()[1]))["pubkey"]


def fetch(context, signer, origin, method, path, data=None, *, actor=1, status=200):
    body = json.dumps(data, separators=(",", ":")).encode() if data is not None else None
    response = context.request.fetch(origin + path, method=method, data=body, max_redirects=0, headers={
        "Authorization": signature(signer, origin, method, path, body, actor),
        "Origin": origin, "Content-Type": "application/json",
    })
    assert response.status == status, (path, response.status, response.text())
    return response.json()


def enter_npub(key):
    alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    generators = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
    bits = "".join(f"{byte:08b}" for byte in bytes.fromhex(key)) + "0000"
    values = [int(bits[i:i + 5], 2) for i in range(0, len(bits), 5)]
    checksum = 1
    hrp = "npub"
    for value in [*(ord(char) >> 5 for char in hrp), 0, *(ord(char) & 31 for char in hrp),
                  *values, 0, 0, 0, 0, 0, 0]:
        high = checksum >> 25
        checksum = ((checksum & 0x1ffffff) << 5) ^ value
        for bit, generator in enumerate(generators):
            if high >> bit & 1:
                checksum ^= generator
    checksum ^= 1
    return "npub1" + "".join(alphabet[value] for value in [
        *values, *((checksum >> (5 * (5 - offset))) & 31 for offset in range(6)),
    ])


def install_browser_signer(page, signer, origin, key, actor, prefix=REQUESTS):
    signed = []

    def sign_event(method, url, body):
        signed.append(method)
        assert url.startswith(origin + prefix)
        header = signature(signer, origin, method, url.removeprefix(origin),
                           base64.b64decode(body) if body is not None else None, actor)
        return json.loads(base64.b64decode(header.split()[1]))

    page.expose_function("fixtureSignRequest", sign_event)
    page.add_init_script("""
    (() => {
      const digest = crypto.subtle.digest.bind(crypto.subtle);
      const bodies = new Map();
      crypto.subtle.digest = async (algorithm, bytes) => {
        const result = await digest(algorithm, bytes);
        const hex = Array.from(new Uint8Array(result), value => value.toString(16).padStart(2, "0")).join("");
        const data = new Uint8Array(bytes);
        let binary = "";
        for (let offset = 0; offset < data.length; offset += 16384) {
          binary += String.fromCharCode(...data.subarray(offset, offset + 16384));
        }
        bodies.set(hex, btoa(binary));
        return result;
      };
      window.nostr = {
        getPublicKey: async () => ACCOUNT,
        signEvent: async event => {
          const tags = Object.fromEntries(event.tags);
          return fixtureSignRequest(tags.method, tags.u, bodies.get(tags.payload) ?? null);
        },
      };
    })();
    """.replace("ACCOUNT", json.dumps(key)))
    return signed


def register_passkey(page, context, signer, origin, key, actor=2):
    cdp = context.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
        "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True,
    }})
    assert page.goto(origin + "/passkeys").ok
    page.locator("#account").fill(key)
    page.locator("#register").click()
    handoff = page.locator("#handoff")
    handoff.wait_for(state="visible")
    data = handoff.input_value().encode()
    path = "/v1/passkeys/register/finish"
    response = context.request.post(origin + path, data=data, headers={
        "Authorization": signature(signer, origin, "POST", path, data, actor),
        "Origin": origin, "Content-Type": "application/json",
    })
    assert response.ok, response.text()


def sign_in_page(page, key, link):
    response = page.goto(link)
    assert response.ok
    assert response.header_value("cache-control") == "private, no-store"
    assert response.header_value("referrer-policy") == "no-referrer"
    expect(page.get_by_role("heading", name="Review access request")).to_be_visible()
    assert page.url == link.split("#")[0]
    page.locator("#account").fill(enter_npub(key))
    page.get_by_role("button", name="Sign in with a passkey").click()
    expect(page.locator("#session")).to_contain_text(key)
    assert page.url == link.split("#")[0]
    expect(page.locator("#link-ready")).to_be_visible()


def sign_manually(page, signer, origin, actor):
    manual = page.locator("#manual")
    expect(manual).to_be_visible()
    method, url = page.locator("#manual-target").inner_text().split(" ", 1)
    body = page.locator("#manual-body").input_value().encode()
    page.locator("#manual-header").fill(signature(signer, origin, method, url.removeprefix(origin), body, actor))
    page.get_by_role("button", name="Send signed request").click()


def exercise(browser, origin, signer):
    requester = principal(signer, origin, 3)
    reviewer = principal(signer, origin, 2)
    applicant = browser.new_context()
    operator = browser.new_context()
    visitor = browser.new_context()
    try:
        fetch(operator, signer, origin, "POST", "/v1/deployment/epochs", {
            "id": "browser-reviewer", "recipient": reviewer,
        }, status=201)
        parent_expiry = int(time()) + 90
        fetch(operator, signer, origin, "POST", "/v1/deployment/epochs", {
            "id": "browser-expiring", "recipient": reviewer, "expires_at": parent_expiry,
        }, status=201)
        reviewer_page = operator.new_page()
        reviewer_page.add_init_script("Date.now = (() => { const real = Date.now; return () => real() + 30_000; })();")
        register_passkey(reviewer_page, operator, signer, origin, reviewer)
        assert reviewer_page.goto(origin + PAGE).ok
        reviewer_page.locator("#account").fill(enter_npub(reviewer))
        reviewer_page.get_by_role("button", name="Open private home").click()
        sign_manually(reviewer_page, signer, origin, 2)
        sign_manually(reviewer_page, signer, origin, 2)
        expect(reviewer_page.locator("#home")).to_be_visible()
        project = reviewer_page.locator("#home-project").inner_text()
        assert project.startswith("home-")
        reviewer_page.locator("#account").fill(enter_npub(requester))
        expect(reviewer_page.locator("#home")).to_be_hidden()
        expect(reviewer_page.locator("#home-project")).to_be_empty()
        reviewer_page.locator("#account").fill(enter_npub(reviewer))
        reviewer_page.get_by_role("button", name="Open private home").click()
        sign_manually(reviewer_page, signer, origin, 2)
        sign_manually(reviewer_page, signer, origin, 2)
        expect(reviewer_page.locator("#home-project")).to_have_text(project)
        assert reviewer_page.goto(origin + "/passkeys").ok
        page = applicant.new_page()
        signatures = install_browser_signer(page, signer, origin, requester, 3)
        assert page.goto(origin + PAGE).ok
        page.locator("#account").fill(enter_npub(requester))
        page.get_by_role("button", name="Connect browser signer").click()
        expect(page.locator("#message")).to_have_text("Browser signer connected.")
        request_form = page.locator("#request-form")
        for field, value in {
            "project": "browser-fixture", "scope": "/task/example/", "permissions": "read, claim",
            "duration": "600", "reason": "<b>Agent needs a scoped grant</b>",
            "ticket": "example", "agent": "runner-a",
        }.items():
            request_form.locator(f"[name={field}]").fill(value)
        reason = request_form.locator("[name=reason]")
        original_reason = reason.input_value()
        reason.fill("界" * 683)
        page.get_by_role("button", name="Send request").click()
        expect(page.locator("#message")).to_contain_text("2048 UTF-8 bytes")
        assert signatures == []
        reason.fill(original_reason)
        with page.expect_response(lambda r: r.url == origin + REQUESTS and r.request.method == "POST") as response:
            page.get_by_role("button", name="Send request").click()
        result = response.value.json()
        assert response.value.status == 201
        link, code = result["handoff"]["link"], result["handoff"]["code"]
        expect(page.locator("#device-code")).to_have_text(code)
        assert page.locator("#approval-link").get_attribute("href") == link
        expect(page.locator("#request-qr")).to_be_visible()
        modules = result["handoff"]["qr_modules"]
        assert page.locator("#request-qr").evaluate("(canvas) => canvas.width") == (len(modules) + 8) * 4
        rendered = page.locator("#request-qr").evaluate("""(canvas) => {
          const side = canvas.width / 4 - 8;
          const context = canvas.getContext("2d");
          return Array.from({length: side}, (_, y) => Array.from({length: side}, (_, x) =>
            context.getImageData((x + 4) * 4, (y + 4) * 4, 1, 1).data[0] === 0 ? "1" : "0").join(""));
        }""")
        assert rendered == modules and result["handoff"]["qr_payload"] == link
        page.get_by_role("link", name="Open approval link").click()
        expect(page.locator("#link-ready")).to_be_visible()
        assert page.url == origin + PAGE
        page.get_by_role("button", name="Request access").click()

        traffic = []
        reviewer_page.on("request", lambda request: traffic.append(request))
        sign_in_page(reviewer_page, reviewer, link)
        assert all("access=" not in request.url and "access=" not in request.headers.get("referer", "")
                   for request in traffic if request.url != link)
        expect(reviewer_page.locator("#review-detail")).to_be_hidden()
        storage = reviewer_page.evaluate("JSON.stringify([localStorage, sessionStorage])")
        assert code not in storage and link.split("#access=")[1] not in storage
        request_path = REQUESTS + "/" + result["request_id"]
        assert fetch(operator, signer, origin, "GET", request_path, actor=3)["state"] == "pending"

        # Neither a browser cookie nor a cross-site origin can authorize a decision.
        assert operator.request.post(origin + REQUESTS + "/decisions", data={}).status == 401
        fetch(operator, signer, origin, "GET", REQUESTS + "/decisions", actor=2, status=404)
        cross_site = operator.request.post(origin + "/v1/passkeys/login/begin", data={"account": reviewer},
                                          headers={"Origin": "https://other.example"})
        assert cross_site.status == 403
        redirected = operator.request.get(origin + PAGE + "?return=https://other.example", max_redirects=0)
        assert not redirected.ok and redirected.headers.get("location") is None

        reviewer_page.get_by_role("button", name="Load request").click()
        sign_manually(reviewer_page, signer, origin, 4)
        expect(reviewer_page.locator("#message")).to_contain_text("does not match")
        assert not any(request.url == origin + REQUESTS + "/preview" for request in traffic)
        reviewer_page.get_by_role("button", name="Load request").click()
        sign_manually(reviewer_page, signer, origin, 2)
        preview_request = next(request for request in traffic if request.url == origin + REQUESTS + "/preview")
        assert preview_request.method == "POST"
        assert preview_request.post_data_json == {"proof": {"kind": "link", "value": link.split("#access=")[1]}}
        expect(reviewer_page.locator("#request-info")).to_contain_text("<b>Agent needs a scoped grant</b>")
        assert reviewer_page.locator("#request-info b").count() == 0
        for value in (origin, "browser-fixture", requester, "runner-a", "read, claim", "/task/example/"):
            expect(reviewer_page.locator("#request-info")).to_contain_text(value)
        assert fetch(operator, signer, origin, "GET", request_path, actor=3)["state"] == "pending"
        duration = reviewer_page.locator("#proposal-form [name=duration]")
        reviewer_page.locator("#parent").select_option("browser-expiring")
        assert 0 < int(duration.input_value()) <= 90
        reviewer_page.locator("#parent").select_option("browser-reviewer")
        expect(duration).to_have_value("600")

        fetch(operator, signer, origin, "POST", "/v1/deployment/grants", {
            "id": "access-changed", "parent_id": "browser-reviewer", "recipient": requester,
            "project": "browser-fixture", "branch": "/task/example/", "actions": ["read"],
            "delegable": False,
        }, actor=2, status=201)
        reviewer_page.get_by_role("button", name="Preview grant").click()
        sign_manually(reviewer_page, signer, origin, 2)
        expect(reviewer_page.locator("#message")).to_contain_text("Access changed")
        expect(reviewer_page.locator("#confirmation")).to_be_hidden()
        assert fetch(operator, signer, origin, "GET", request_path, actor=3)["state"] == "pending"

        reviewer_page.get_by_role("button", name="Load request").click()
        sign_manually(reviewer_page, signer, origin, 2)
        expect(reviewer_page.locator("#current-access")).to_contain_text("/task/example/ · read")
        delta = reviewer_page.locator("#request-info dt").filter(has_text="Permissions to add")
        expect(delta.locator("xpath=following-sibling::dd[1]")).to_have_text("claim")
        reviewer_page.locator("#parent").select_option("browser-reviewer")
        reviewer_page.locator("#proposal-form [name=permissions]").fill("read")
        reviewer_page.locator("#proposal-form [name=scope]").fill("/task/example/child/")
        reviewer_page.get_by_role("button", name="Preview grant").click()
        sign_manually(reviewer_page, signer, origin, 2)
        expect(reviewer_page.locator("#proposal-info")).to_contain_text("/task/example/child/")
        reviewer_page.locator("#parent").select_option("browser-expiring")
        expect(reviewer_page.locator("#parent-expiry")).to_contain_text("UTC")
        duration = reviewer_page.locator("#proposal-form [name=duration]")
        assert 0 < int(duration.input_value()) <= 90
        assert duration.input_value() == duration.get_attribute("max")
        reviewer_page.get_by_role("button", name="Preview grant").click()
        with reviewer_page.expect_response(origin + REQUESTS + "/preview") as capped:
            sign_manually(reviewer_page, signer, origin, 2)
        assert capped.value.json()["proposed_grant"]["expires_at"] <= parent_expiry
        fresh = fetch(operator, signer, origin, "POST", REQUESTS, {
            **result["request"], "operation_id": "fresh-during-decision",
            "reason": "A newly opened review must survive an earlier decision",
        }, actor=3, status=201)

        def deliver_decision_after_opening_link(route):
            reply = route.fetch()
            fragment = fresh["handoff"]["link"].split("#")[1]
            reviewer_page.evaluate("(fragment) => { location.hash = fragment; }", fragment)
            expect(reviewer_page.locator("#review-detail")).to_be_hidden()
            route.fulfill(response=reply)

        decision_url = origin + REQUESTS + "/decisions"
        reviewer_page.route(decision_url, deliver_decision_after_opening_link, times=1)
        with reviewer_page.expect_response(decision_url) as approval:
            reviewer_page.get_by_role("button", name="Grant access").click()
            sign_manually(reviewer_page, signer, origin, 2)
        assert approval.value.ok
        expect(reviewer_page.locator("#link-ready")).to_be_visible()
        reviewer_page.get_by_role("button", name="Load request").click()
        sign_manually(reviewer_page, signer, origin, 2)
        expect(reviewer_page.locator("#request-info")).to_contain_text(fresh["request"]["reason"])
        assert fetch(operator, signer, origin, "GET", request_path + "/effective", actor=3)["grant"]["permissions"] == ["read"]
        page.get_by_role("button", name="Check status").click()
        expect(page.locator("#request-state")).to_contain_text("Approved")
        expect(page.locator("#handoff")).to_be_hidden()

        # Use a fresh device code for denial and an expired link for the unavailable state.
        body = {**result["request"], "operation_id": "code-denial"}
        denied = fetch(operator, signer, origin, "POST", REQUESTS, body, actor=3, status=201)
        reviewer_page.locator("#code").fill(denied["handoff"]["code"])
        reviewer_page.get_by_role("button", name="Load request").click()
        sign_manually(reviewer_page, signer, origin, 2)
        reviewer_page.get_by_role("button", name="Preview grant").click()
        sign_manually(reviewer_page, signer, origin, 2)
        reviewer_page.get_by_role("button", name="Deny request").click()
        sign_manually(reviewer_page, signer, origin, 2)
        expect(reviewer_page.locator("#message")).to_have_text("Request denied.")
        assert fetch(operator, signer, origin, "GET", REQUESTS + "/" + denied["request_id"], actor=3)["state"] == "denied"

        waiting = fetch(operator, signer, origin, "POST", REQUESTS, {
            **body, "operation_id": "visitor-denial",
        }, actor=3, status=201)
        unprivileged = visitor.new_page()
        assert unprivileged.goto(waiting["handoff"]["link"]).ok
        unprivileged.locator("#account").fill(principal(signer, origin, 4))
        unprivileged.get_by_role("button", name="Load request").click()
        sign_manually(unprivileged, signer, origin, 4)
        expect(unprivileged.locator("#message")).to_contain_text("Request unavailable")
        expect(unprivileged.locator("#review-detail")).to_be_hidden()
        assert fetch(operator, signer, origin, "GET", REQUESTS + "/" + waiting["request_id"], actor=3)["state"] == "pending"

        expired = fetch(operator, signer, origin, "POST", REQUESTS, {
            **body, "operation_id": "expired-link", "request_ttl_seconds": 1,
        }, actor=3, status=201)
        sleep(1.1)
        assert reviewer_page.goto(origin + "/passkeys").ok
        assert reviewer_page.goto(expired["handoff"]["link"]).ok
        expect(reviewer_page.locator("#session")).to_contain_text(reviewer)
        reviewer_page.get_by_role("button", name="Load request").click()
        sign_manually(reviewer_page, signer, origin, 2)
        expect(reviewer_page.locator("#message")).to_contain_text("Request unavailable")
        expect(reviewer_page.locator("#review-detail")).to_be_hidden()
    finally:
        visitor.close()
        operator.close()
        applicant.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=["sqlite", "workerd"])
    parser.add_argument("--worker-config", type=Path)
    args = parser.parse_args()
    worker_host = partial(worker, config=args.worker_config) if args.worker_config else suite_worker()
    signer = build_signer()
    with sync_playwright() as pw, pw.chromium.launch(channel="chrome") as browser:
        for name, host in [("sqlite", native), ("workerd", worker_host)]:
            if args.host and args.host != name:
                continue
            with TemporaryDirectory() as state, local_origin(host, Path(state)) as origin:
                exercise(browser, origin, signer)
                print(name, flush=True)
