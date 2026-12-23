"""Verify directory grants in two independent Chrome contexts on each host."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from playwright.sync_api import expect, sync_playwright

from iam_browser import fetch, install_browser_signer, principal
from iam_passkeys import local_origin
from run import native, suite_worker
from signing import build_signer

PAGE = "/v1/deployment/agent-access"
API = "/v1/deployment/agents"


def submit(page, operation, status=200):
    with page.expect_response(lambda response: response.url.startswith(page.url.removesuffix(PAGE) + API)) as received:
        page.locator(f'button[value="{operation}"]').click()
    assert received.value.status == status, (operation, received.value.status)
    result = page.locator("#result")
    if status == 404:
        expect(page.locator("#status")).to_have_text("route or agent not found")
        expect(result).to_be_empty()
        return
    expect(page.locator("#status")).to_have_text("Request completed.")
    return json.loads(result.inner_text())


def exercise(browser, signer, origin):
    owner = browser.new_page()
    visitor = browser.new_page()
    try:
        key = principal(signer, origin, 2)
        fetch(owner.context, signer, origin, "POST", "/v1/deployment/epochs", {
            "id": "directory", "recipient": principal(signer, origin, 3),
        }, status=201)
        for page, actor in [(owner, 3), (visitor, 2)]:
            page.set_default_timeout(5000)
            install_browser_signer(page, signer, origin, principal(signer, origin, actor), actor, API)
            assert page.goto(origin + PAGE).ok
            page.locator("#agent input[name=agent]").fill("assistant")
        owner.locator("#agent input[name=name]").fill("Browser assistant")
        submit(owner, "register", 201)
        submit(visitor, "details", 404)
        grant = owner.locator("#grant")
        for field, value in [("agent", "assistant"), ("id", "reader"), ("principal", key)]:
            grant.locator(f"input[name={field}]").fill(value)
        grant.locator("input[value=discover]").check()
        submit(owner, "grant", 201)
        assert submit(owner, "grants")["grants"][0]["id"] == "reader"
        assert submit(visitor, "details")["name"] == "Browser assistant"
        submit(owner, "revoke")
        submit(visitor, "details", 404)
    finally:
        owner.close()
        visitor.close()


if __name__ == "__main__":
    signer = build_signer()
    with sync_playwright() as pw, pw.chromium.launch(channel="chrome") as browser:
        for name, host in [("sqlite", native), ("workerd", suite_worker())]:
            with TemporaryDirectory() as state, local_origin(host, Path(state)) as origin:
                start = monotonic()
                exercise(browser, signer, origin)
                print(name, "directory browser lifecycle", round(monotonic() - start, 3), flush=True)
