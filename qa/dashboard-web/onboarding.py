"""Test the deployed entrypoint directly on a disposable workerd host."""
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
import sys

from playwright.sync_api import expect, sync_playwright
from iam_browser import fetch, principal
from iam_passkeys import local_origin
from run import worker
from signing import build_signer


def exercise(browser, origin, signer):
    admin = browser.new_context()
    visitor = browser.new_context()
    project = "/projects/onboarding"
    scope = "/task/example/"
    key = principal(signer, origin, 2)
    fetch(admin, signer, origin, "POST", "/v1/deployment/epochs",
          {"id": "test", "recipient": key}, status=201)

    def post(route, body, status=201):
        return fetch(admin, signer, origin, "POST", project + route, body, actor=2, status=status)

    post("/bootstrap", {"recipient": key})
    post("/nodes", {"id": "example", "path": scope, "title": "Approved example"})
    post("/nodes", {"id": "outside", "path": "/task/outside/", "title": "Outside scope"})
    issued = post("/dashboard/invitations/issue", {"scope": scope})
    page = visitor.new_page()
    page.set_default_timeout(10000)
    errors = []
    page.on("pageerror", lambda error: errors.append(error.name))
    start = perf_counter()
    assert page.goto(origin + "/").ok
    assert visitor.request.get(origin + project + "/tasks/ready").status == 401
    assert visitor.request.get(origin + "/dashboard/fixture.js").status != 200
    for name in ("auth", "graph", "platform", "status"):
        wasm = visitor.request.get(origin + f"/dashboard/{name}_bg.wasm")
        assert wasm.headers["content-type"] == "application/wasm"
        assert wasm.body().startswith(b"\0asm")
    page.locator('a[href="/dashboard/"]').click()
    expect(page.locator("#invitation")).to_be_visible()
    for name, value in [("project", "onboarding"), ("invitation_id", issued["invitation_id"]),
                        ("secret", issued["secret"])]:
        page.locator(f"#invitation [name={name}]").fill(value)
    page.locator("#invitation button").click()
    expect(page.locator("#target-scope")).to_have_text(scope)
    fingerprint = page.locator("#fingerprint").inner_text()
    with page.expect_response(lambda response: response.url.endswith("/invitations/pair")) as response:
        page.locator("#pair").click()
    assert response.value.json()["browser_key"] == fingerprint
    expect(page.locator("#open")).to_be_visible()
    expect(page.locator("#view")).to_be_hidden()
    post("/dashboard/invitations/approve",
         {"invitation_id": issued["invitation_id"], "browser_key": fingerprint}, 200)
    page.locator("#open").click()
    expect(page.locator("#view")).to_contain_text("Approved example")
    expect(page.locator("#view")).not_to_contain_text("Outside scope")
    assert not errors, errors
    print(f"Invitation through scoped read in {(perf_counter() - start) * 1000:.0f} ms")
    visitor.close()
    admin.close()


if __name__ == "__main__":
    signer = build_signer()
    launch = partial(worker, config=Path(sys.argv[1]).resolve())
    with TemporaryDirectory() as state, local_origin(launch, Path(state)) as origin:
        with sync_playwright() as pw, pw.chromium.launch(channel="chrome") as browser:
            exercise(browser, origin, signer)
