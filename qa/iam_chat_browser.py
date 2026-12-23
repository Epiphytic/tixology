"""Exercise the accessible workspace chat entry point in Chrome."""
import argparse
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright

from iam_passkeys import local_origin
from run import native, suite_worker


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=["sqlite", "workerd"], required=True)
    parser.add_argument("--native", type=Path)
    args = parser.parse_args()
    host = partial(native, executable=args.native) if args.host == "sqlite" else suite_worker()
    with TemporaryDirectory() as state, local_origin(host, Path(state)) as origin:
        with sync_playwright() as playwright, playwright.chromium.launch(channel="chrome") as browser:
            page = browser.new_page(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
            assert page.goto(origin + "/v1/deployment/request").ok
            toggle = page.get_by_role("button", name="Agent chat", exact=True)
            toggle.focus()
            page.keyboard.press("Enter")
            expect(toggle).to_have_attribute("aria-expanded", "true")
            expect(page.get_by_role("region", name="Agent chat")).to_be_visible()
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            expect(page.get_by_role("button", name="Sign in with a passkey")).to_be_visible()
