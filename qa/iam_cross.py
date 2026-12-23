"""Exercise CLI/browser interoperability through the isolated guest's stdio."""
import argparse
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from io import BytesIO
import json
from pathlib import Path
import select
import shutil
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time
from urllib.parse import urlsplit

from PIL import Image
from playwright.sync_api import sync_playwright, expect
import zxingcpp

from iam_browser import (PAGE, REQUESTS, fetch, install_browser_signer, principal,
                         register_passkey, sign_in_page, sign_manually)
from iam_passkeys import local_origin
from run import native, suite_worker
from signing import build_signer

GUEST = "tix-iam11-qa"
START = """
set -eu
export HOME=$(mktemp -d)
trap 'rm -r "$HOME"' EXIT
export XDG_RUNTIME_DIR=$HOME/run
mkdir -m700 "$XDG_RUNTIME_DIR"
dbus-run-session -- sh -ec '
    printf disposable | gnome-keyring-daemon --unlock --components=secrets >/dev/null
    exec python3 -B qa/iam_guest.py "$1"
' sh "$1"
"""


@contextmanager
def guest(origin):
    # Keep both HTTP endpoints on loopback at the same origin. Only relay
    # deployment fixture requests to this test's ephemeral port.
    port = urlsplit(origin).port
    if origin != f"http://localhost:{port}":
        raise ValueError("requires an ephemeral loopback fixture")
    network = subprocess.check_output(["podman", "inspect", "--format", "{{.HostConfig.NetworkMode}}",
                                       GUEST], text=True).strip()
    if network != "none":
        raise RuntimeError("the qualification guest must have networking disabled")
    with subprocess.Popen(["podman", "exec", "-i", GUEST, "sh", "-c", START, "sh", str(port)],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
        def send(message):
            process.stdin.write(json.dumps(message) + "\n")
            process.stdin.flush()

        def call(profile, *args, data="", denied=False):
            statuses = []
            send({"args": args, "profile": profile, "input": data})
            while True:
                if not select.select([process.stdout], [], [], 35)[0]:
                    raise TimeoutError("guest did not reply")
                message = json.loads(process.stdout.readline())
                if "exit" in message:
                    if denied:
                        assert message["exit"] != 0 and statuses[-1:] in ([403], [404]), statuses
                    else:
                        assert message["exit"] == 0, (args[:2], message["exit"], statuses)
                    return message
                path = message["path"]
                if (not path.startswith(("/v1/deployment/", "/projects/iam-cross/"))
                        or ".." in path or message["method"] not in ("GET", "POST")):
                    raise ValueError("unexpected fixture route")
                with closing(HTTPConnection("localhost", port, timeout=10)) as conn:
                    conn.request(message["method"], path, message["body"].encode(), {
                        "Authorization": message["auth"], "Content-Type": "application/json",
                    })
                    response = conn.getresponse()
                    statuses.append(response.status)
                    body = response.read().decode()
                    send({"body": body, "status": response.status})

        try:
            yield call
        finally:
            if process.poll() is None:
                try:
                    send({})
                    process.wait(timeout=35)
                finally:
                    if process.poll() is None:
                        process.kill()
            assert process.returncode == 0


def exercise(browser, origin, signer, cli):
    with browser.new_context() as context:
        reviewer = principal(signer, origin, 2)
        admin = cli("admin", "signup")["result"]["public_key"]
        for name, key in [("browser", reviewer), ("guest", admin)]:
            fetch(context, signer, origin, "POST", "/v1/deployment/epochs",
                  {"id": name, "recipient": key}, status=201)

        cli("admin", "request", "POST", "/bootstrap", "--json", "-", data=json.dumps({"recipient": admin}))
        cli("admin", "create", "example", "Read this ticket")
        cli("admin", "create", "other", "Outside approved scope")
        worker = cli("worker", "signup")["result"]["public_key"]
        cli("worker", "request", "GET", "/nodes/example", denied=True)
        # Enrollment from the CLI, then an independent browser decision.
        page = context.new_page()
        register_passkey(page, context, signer, origin, reviewer)
        request = cli("worker", "join", "--state", "state", "--scope", "/task/example/",
                      "--permission", "read", "--reason", "Cross-client check",
                      "--agent-identity", "fixture", "--ticket", "example", "--handoff-file", "handoff")
        sign_in_page(page, reviewer, request["link"])
        for label in ("Load request", "Preview grant", "Grant access"):
            page.get_by_role("button", name=label).click()
            sign_manually(page, signer, origin, 2)
        expect(page.locator("#message")).to_have_text("Access granted.")
        status = cli("worker", "access", "status", "--state", "state")["result"]
        assert status["access_verified"] and status["request_id"] == request["result"]["request_id"]
        assert cli("worker", "request", "GET", "/nodes/example")["result"]["id"] == "example"
        cli("worker", "request", "GET", "/nodes/other", denied=True)
        cli("worker", "create", "forbidden", "No writes",
            "--path", "/task/example/forbidden/", denied=True)
        grant_id = "iam-" + status["request_id"]
        grants = cli("worker", "access", "list")["result"]["grants"]
        assert len(grants) == 1 and grants[0]["id"] == grant_id
        assert grants[0]["permissions"] == ["read"] and grants[0]["scope"] == "/task/example/"
        fetch(context, signer, origin, "POST", "/v1/deployment/grants/" + grant_id + "/revoke", {}, actor=2)
        cli("worker", "request", "GET", "/nodes/example", denied=True)
        assert not cli("worker", "access", "status", "--state", "state")["result"]["access_verified"]

        expires = int(time()) + 4
        fetch(context, signer, origin, "POST", "/v1/deployment/grants", {
            "id": "temporary", "parent_id": "browser", "recipient": worker, "project": "iam-cross",
            "branch": "/task/example/", "actions": ["read"], "expires_at": expires,
        }, actor=2, status=201)
        assert cli("worker", "request", "GET", "/nodes/example")["result"]["id"] == "example"
        sleep(max(0, expires - time() + 0.2))
        cli("worker", "request", "GET", "/nodes/example", denied=True)
        for actor, name, parent in [(1, "primary", None), (5, "delegated", "primary")]:
            fetch(context, signer, origin, "POST", "/v1/deployment/roles", {
                "id": name, "parent_id": parent, "recipient": principal(signer, origin, 5 if actor == 1 else 6),
                "role": "deployment-superuser",
            }, actor=actor, status=201)
        # Removing the parent would retire its only successor as well.
        fetch(context, signer, origin, "POST", "/v1/deployment/grants/primary/revoke", {}, status=409)
        fetch(context, signer, origin, "POST", "/v1/deployment/grants/delegated/revoke", {}, status=200)
        fetch(context, signer, origin, "POST", "/v1/deployment/grants/primary/revoke", {}, status=409)

    # Scan the browser's actual QR canvas and use a separate CLI approver.
    with browser.new_context() as applicant:
        key = principal(signer, origin, 3)
        page = applicant.new_page()
        install_browser_signer(page, signer, origin, key, 3)
        assert page.goto(origin + PAGE).ok
        page.locator("#account").fill(key)
        page.get_by_role("button", name="Connect browser signer").click()
        expect(page.locator("#message")).to_have_text("Browser signer connected.")
        for field, value in {"project": "iam-cross", "scope": "/task/example/",
                             "permissions": "read", "duration": "600", "reason": "Review"}.items():
            page.locator(f"#request-form [name={field}]").fill(value)
        with page.expect_response(origin + REQUESTS) as response:
            page.get_by_role("button", name="Send request").click()
        assert response.value.status == 201
        png = page.locator("#request-qr").screenshot()
        qr = zxingcpp.read_barcode(Image.open(BytesIO(png)))
        assert qr and qr.text == page.locator("#approval-link").get_attribute("href")
        code = page.locator("#device-code").inner_text()
        proposal = ["--proof-stdin", "--parent", "guest", "--scope", "/task/example/",
                    "--permission", "read", "--expires-at", str(int(time()) + 240)]
        preview = cli("admin", "access", "inspect", *proposal, data=qr.text)["result"]
        assert preview["requester"] == key
        approval = cli("admin", "access", "approve", *proposal, "--operation-id", "cross-approval",
                       "--confirm-digest", preview["review_digest"], data=code)["result"]
        assert approval["grant"]["recipient"] == key
        page.get_by_role("button", name="Check status").click()
        expect(page.locator("#request-state")).to_contain_text("Approved")
        expect(page.locator("#handoff")).to_be_hidden()
        return (request["link"].split("#access=")[1], request["code"], qr.text.split("#access=")[1], code)


def check_retained_files(root, secrets):
    needles = {secret.encode() for secret in secrets}
    needles.update(secret.replace("-", "").upper().encode() for secret in secrets if "-" in secret)
    checked = 0
    for path in root.rglob("*"):
        if path.is_file() and not path.is_symlink():
            checked += 1
            with path.open("rb") as source:
                tail = b""
                while data := source.read(65536):
                    block = tail + data
                    if any(needle in block for needle in needles):
                        raise AssertionError("raw handoff retained in fixture state")
                    tail = block[-64:]
    assert checked > 0
    return checked


def verify_scanner():
    code = "AB12-CD34-AB12-CD34-AB12"
    with TemporaryDirectory() as tmp:
        for raw in (code, code.replace("-", ""), "b" * 64):
            (Path(tmp) / "fixture").write_bytes(b"x" * 65533 + raw.encode())
            try:
                check_retained_files(Path(tmp), (code, "b" * 64))
            except AssertionError:
                continue
            raise AssertionError("scanner missed a handoff across a block boundary")


if __name__ == "__main__":
    verify_scanner()
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=["sqlite", "workerd"])
    args = parser.parse_args()
    signer = build_signer()
    with sync_playwright() as pw, pw.chromium.launch(channel="chrome") as browser:
        for name, launch in [("sqlite", native), ("workerd", suite_worker())]:
            if args.host and args.host != name:
                continue
            with TemporaryDirectory() as tmp:
                state = Path(tmp) / "live"
                state.mkdir()
                with local_origin(launch, state) as origin, guest(origin) as cli:
                    start = monotonic()
                    secrets = exercise(browser, origin, signer, cli)
                    elapsed = monotonic() - start
                count = check_retained_files(state, secrets)
                backup = shutil.copytree(state, Path(tmp) / "backup", symlinks=True)
                assert check_retained_files(backup, secrets) == count
                print(name, "both directions verified", round(elapsed, 3), "files per copy", count, flush=True)
