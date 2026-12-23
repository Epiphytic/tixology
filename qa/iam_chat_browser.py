"""Exercise the accessible workspace chat entry point in Chrome."""
import argparse
import fcntl
from base64 import b64decode, b64encode
import json
import re
import signal
import subprocess
from time import perf_counter
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright

from iam_browser import fetch, install_browser_signer, principal, register_passkey
from iam_passkeys import local_origin
from run import native, suite_worker, worker
from signing import build_signer


def suspend_response(page, endpoint, body):
    page.evaluate("""({endpoint, body}) => {
      const send = window.fetch;
      window.fetch = (url, options) => {
        if (!url.endsWith(endpoint)) return send(url, options);
        window.fetch = send;
        return new Promise(resolve => {
          document.documentElement.dataset.chatTestPending = endpoint;
          window.resumeChatResponse = () => {
            delete document.documentElement.dataset.chatTestPending;
            delete window.resumeChatResponse;
            resolve(new Response(JSON.stringify(body), {headers: {"Content-Type": "application/json"}}));
          };
        });
      };
    }""", {"endpoint": endpoint, "body": body})


def exercise_signed_chat(browser, origin, cli, fixture_root, profile, qualification=False):
    signer = build_signer()
    with browser.new_context(viewport={"width":390,"height":844}, is_mobile=True, has_touch=True) as context:
        page = context.new_page()
        page.set_default_timeout(15000)
        human = principal(signer, origin, 2)
        owner = principal(signer, origin, 3)
        deployment = "/v1/deployment"
        leaked = []
        signed_messages = set()
        private_encodings = {
            encoded for actor in (2, 4)
            for encoded in (f"{actor:064x}", b64encode(actor.to_bytes(32, "big")).decode())
        }
        def check_wire(request):
            material = request.url + (request.post_data or "") + str(request.headers)
            if any(key in material for key in private_encodings):
                leaked.append(request.method)
            if request.method == "POST" and request.url.endswith("/messages"):
                header = request.headers.get("authorization", "")
                if header.startswith("Nostr "):
                    event = json.loads(b64decode(header.removeprefix("Nostr ")))
                    signed_messages.add(event["pubkey"])
        if qualification:
            page.on("request", check_wire)

        def post(path, data=None, actor=2, code=200):
            return fetch(context, signer, origin, "POST", path, data, actor=actor, status=code)

        post(deployment + "/epochs", {"id":"directory","recipient":owner}, 1, 201)
        post(deployment + "/agents", {"id":"assistant","name":"Fixture assistant"}, 3, 201)
        post(deployment + "/agents/assistant/grants", {
            "id":"chat","principal":human,"actions":["converse"],
        }, 3, 201)
        for project in ("work", "second"):
            post(f"/projects/{project}/bootstrap", actor=3, code=201)
            post(deployment + "/roles", {
                "id":project,"parent_id":"directory","recipient":human,
                "role":"project-administrator","project":project,
            }, 3, 201)
        register_passkey(page, context, signer, origin, human)
        install_browser_signer(page, signer, origin, human, 2, "/")
        adapter = fixture_root / "chat-adapter"
        adapter.write_text("""#!/bin/sh
IFS= read -r input || test -n "$input" || exit 1
printf '%s\n' '{"text":"Signed adapter response"}'
""")
        adapter.chmod(0o700)
        home = fixture_root / "cli-home"
        home.mkdir(mode=0o700)
        env = {"HOME":str(home), "PATH":"/usr/bin:/bin"}

        for scope in ("personal", "one", "all", "simulated-cold", "simulated-warm", "deny"):
            simulated = scope.startswith("simulated-")
            local = fixture_root / ("listener-simulator" if simulated else "listener-" + scope)
            command = [str(cli.resolve()),"--origin",origin,"human-listener","--root",str(local)]
            configuration = ["--simulator-project", "work"] if simulated else []
            warm_owner = local / "simulator" / "warm-owner"
            if scope == "simulated-warm":
                known_warm = warm_owner.read_bytes()
            else:
                subprocess.run([*command,"init","--engine",str(adapter),*configuration],
                               env=env, check=True, timeout=10)
            start_time = perf_counter()
            flags = ["--allow-write","--allow-admin"] if scope == "all" else []
            process = subprocess.Popen([*command,"pair","--print-url",*flags],
                                       env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                link = process.stdout.readline().strip()
                assert link.startswith(origin + deployment + "/request#listener="), link
                assert "&code=" not in link
                printed = process.stderr.readline().strip()
                assert printed.startswith("Listener comparison code: ")
                compare = printed.removeprefix("Listener comparison code: ")
                assert re.fullmatch(r"[0-9a-f]{32}", compare)
                response = page.goto(link)
                assert response is None or response.ok
                code_box = page.get_by_role("textbox", name="Listener code")
                expect(code_box).to_have_value("")
                code_box.fill(compare)
                assert "#listener" not in page.url
                if scope == "personal":
                    page.locator("#account").fill(human)
                    page.get_by_role("button", name="Sign in with a passkey").click()
                    expect(page.locator("#session")).to_contain_text(human)
                page.get_by_role("button", name="Connect browser signer").click()
                page.get_by_role("button", name="Confirm matching code").press("Enter")
                expect(page.locator("#chat-agent")).to_have_value("assistant")
                page.locator("#chat-scope").select_option("one" if scope == "deny" or simulated else scope)
                if scope == "one" or simulated:
                    page.get_by_role("button", name="Find eligible projects").click()
                    page.locator("#chat-project").select_option("work")
                if scope == "simulated-cold":
                    expect(page.locator('#chat-placement option[value="simulated-warm"]')).to_be_disabled()
                    expect(page.locator("#chat-placement-status")).to_contain_text("No verified warm host")
                    bound = page.evaluate("JSON.parse(sessionStorage.getItem('tix-agent-chat'))")
                    post("/v1/passkeys/listener-pairings/intent", {
                        "pairing":bound["pairing"],"agent":"assistant","mode":"read-only",
                        "projects":{"work":["/task/"]},"placement":{"simulated":{"mode":"warm"}},
                    },code=409)
                if simulated:
                    page.locator("#chat-placement").select_option(scope)
                if scope == "all":
                    page.locator("#chat-mode").select_option("admin")
                page.get_by_role("button", name="Review chat access").click()
                expect(page.get_by_role("heading", name="Confirm session access")).to_be_visible(timeout=15000)
                assert not any((local / "runs").iterdir())
                stop = page.get_by_role("button", name="Stop chat")
                if scope == "deny":
                    stop.click()
                    expect(page.locator("#chat-status")).to_contain_text("Chat stopped")
                    assert not any((local / "runs").iterdir())
                    if qualification:
                        print("HAC17: denied before worker spawn", flush=True)
                    continue
                if simulated:
                    expect(page.locator("#chat-review-projects")).to_contain_text("Cloud simulator")
                    expect(page.locator("#chat-review-projects")).to_contain_text(scope.removeprefix("simulated-"))
                if scope == "personal":
                    expect(page.locator("#chat-review-projects")).to_contain_text("home-")
                if scope == "all":
                    expect(page.locator("#chat-review-projects")).to_contain_text("work")
                    expect(page.locator("#chat-review-projects")).to_contain_text("second")
                    page.get_by_role("button", name="Approve and start chat").click()
                    expect(page.locator("#chat-error")).to_contain_text("Confirm administrative access")
                    assert not any((local / "runs").iterdir())
                    page.locator("#chat-admin-confirm").check()
                    page.route("**/listener-pairings/confirm", lambda route: route.fulfill(status=404), times=1)
                    page.get_by_role("button", name="Approve and start chat").click()
                    expect(page.locator("#chat-status")).to_contain_text("refreshed manifest")
                    expect(page.locator("#chat-admin-confirm")).not_to_be_checked()
                    assert not any((local / "runs").iterdir())
                    page.locator("#chat-admin-confirm").check()
                page.get_by_role("button", name="Approve and start chat").click()
                expect(page.get_by_role("heading", name="Conversation", exact=True)).to_be_visible(timeout=20000)
                if scope == "all":
                    page.locator("#chat-target").select_option("second")
                composer = page.get_by_role("textbox", name="Message", exact=True)
                composer.fill("Fixture prompt")
                if scope == "personal":
                    page.route("**/conversations/*/messages",
                               lambda route: route.fulfill(status=503), times=1)
                    page.get_by_role("button", name="Send message").click()
                    expect(page.locator("#chat-error")).to_contain_text("503")
                    expect(composer).to_have_value("Fixture prompt")
                page.get_by_role("button", name="Send message").click()
                expect(page.get_by_role("log")).to_contain_text("Signed adapter response", timeout=20000)
                if scope == "personal" and qualification:
                    other = principal(signer, origin, 4)
                    post(deployment + "/agents/assistant/grants", {
                        "id":"concurrent-human","principal":other,"actions":["converse"],
                    }, 3, 201)
                    post(deployment + "/roles", {
                        "id":"concurrent-viewer","parent_id":"directory","recipient":other,
                        "role":"viewer","project":"work",
                    }, 3, 201)
                    other_root = fixture_root / "concurrent-listener"
                    other_command = [str(cli.resolve()),"--origin",origin,"human-listener","--root",str(other_root)]
                    subprocess.run([*other_command,"init","--engine",str(adapter)],env=env,check=True,timeout=10)
                    second_worker = subprocess.Popen([*other_command,"pair","--print-url"],env=env,
                                                     stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
                    try:
                        second_url = second_worker.stdout.readline().strip()
                        second_code = second_worker.stderr.readline().strip().removeprefix("Listener comparison code: ")
                        assert second_url.startswith(origin + deployment + "/request#listener=")
                        assert re.fullmatch(r"[0-9a-f]{32}",second_code)
                        with browser.new_context() as second:
                            visitor = second.new_page()
                            visitor.on("request", check_wire)
                            register_passkey(visitor, second, signer, origin, other, actor=4)
                            install_browser_signer(visitor, signer, origin, other, 4, "/")
                            assert visitor.goto(second_url).ok
                            visitor.locator("#account").fill(other)
                            visitor.get_by_role("button",name="Sign in with a passkey").click()
                            expect(visitor.locator("#session")).to_contain_text(other)
                            visitor.get_by_role("button",name="Connect browser signer").click()
                            visitor.get_by_label("Listener code").fill(second_code)
                            visitor.get_by_role("button",name="Confirm matching code").click()
                            expect(visitor.locator("#chat-agent")).to_have_value("assistant")
                            visitor.locator("#chat-scope").select_option("personal")
                            visitor.get_by_role("button",name="Review chat access").click()
                            visitor.get_by_role("button",name="Approve and start chat").click()
                            visitor.get_by_role("textbox",name="Message",exact=True).fill("Only the second human can read this.")
                            visitor.get_by_role("button",name="Send message").click()
                            expect(visitor.get_by_role("log")).to_contain_text("Signed adapter response")
                            expect(visitor.get_by_role("log")).not_to_contain_text("Fixture prompt")
                            assert process.poll() is None and second_worker.poll() is None
                            expect(page.get_by_role("log")).to_contain_text("Signed adapter response")
                            expect(page.get_by_role("log")).not_to_contain_text("Only the second human can read this.")
                            visitor.get_by_role("button",name="Stop chat").click()
                            expect(visitor.locator("#chat-status")).to_contain_text("Chat stopped")
                    finally:
                        if second_worker.poll() is None:
                            second_worker.terminate()
                        second_worker.communicate(timeout=10)
                    assert {human, other} <= signed_messages, "missing signed outgoing message"
                    assert not leaked, "private fixture key left the browser signer"
                    print("HAC17: concurrent humans and signer wire isolation", flush=True)
                if scope == "simulated-cold":
                    bound = page.evaluate("JSON.parse(sessionStorage.getItem('tix-agent-chat'))")
                    process.send_signal(signal.SIGSTOP)
                    try:
                        expect(page.locator("#chat-send-button")).to_be_disabled(timeout=12000)
                        expect(page.locator("#chat-status")).to_contain_text("placement is unavailable")
                        post("/v1/passkeys/conversations/" + bound["thread"] + "/messages", {
                            "id":"unavailable","text":"Do not queue on stale readiness",
                        })
                        post("/v1/passkeys/listener-pairings/enqueue", {
                            "pairing":bound["pairing"],"session":bound["session"],
                            "project":bound["target"],"conversation":bound["thread"],"message":"unavailable",
                        },code=409)
                    finally:
                        process.send_signal(signal.SIGCONT)
                    expect(page.locator("#chat-send-button")).to_be_enabled(timeout=12000)
                    runs = set((local / "runs").rglob("control.json"))
                    with (local / "simulator" / "turn.lock").open("r+b") as lock:
                        fcntl.flock(lock, fcntl.LOCK_EX)
                        process.send_signal(signal.SIGSTOP)
                        try:
                            post("/v1/passkeys/conversations/" + bound["thread"] + "/messages", {
                                "id":"decline","text":"Do not run without the selected simulator",
                            })
                            queued = post("/v1/passkeys/listener-pairings/enqueue", {
                                "pairing":bound["pairing"],"session":bound["session"],
                                "project":bound["target"],"conversation":bound["thread"],"message":"decline",
                            })
                            assert queued["state"] == "queued"
                            process.send_signal(signal.SIGCONT)
                            expect(page.locator("#chat-status")).to_contain_text("The last message did not run", timeout=12000)
                            assert set((local / "runs").rglob("control.json")) == runs
                        finally:
                            process.send_signal(signal.SIGCONT)
                if scope == "simulated-warm":
                    assert warm_owner.read_bytes() == known_warm
                if profile:
                    print(f"{scope}: pairing through first reply in {perf_counter() - start_time:.3f}s", flush=True)
                page.reload()
                page.get_by_role("button", name="Connect browser signer").click()
                expect(page.get_by_role("log")).to_contain_text("Signed adapter response")
                if scope == "all":
                    page.get_by_role("button", name="Sign out").click()
                    expect(page.get_by_role("heading", name="Conversation", exact=True)).to_be_hidden()
                    expect(page.get_by_role("button", name="Sign out")).to_be_hidden()
                    page.locator("#account").fill(human)
                    page.get_by_role("button", name="Sign in with a passkey").click()
                    expect(page.locator("#session")).to_contain_text(human)
                elif scope == "personal":
                    suspend_response(page, "/listener-pairings/enqueue", {"state":"queued"})
                    composer.fill("This queued send is stalled")
                    page.get_by_role("button", name="Send message").click()
                    expect(page.locator("html")).to_have_attribute(
                        "data-chat-test-pending", "/listener-pairings/enqueue")
                    page.route("**/listener-pairings/stop", lambda route: route.fulfill(status=503), times=1)
                    stop.click()
                    expect(page.locator("#chat-error")).to_contain_text("503")
                    page.route("**/passkeys/logout", lambda route: route.fulfill(status=503), times=1)
                    page.get_by_role("button", name="Sign out").click()
                    expect(page.locator("#message")).to_contain_text("503")
                    expect(stop).to_be_visible()
                    expect(page.get_by_role("heading", name="Conversation", exact=True)).to_be_hidden()
                    stop.click()
                    expect(page.locator("#chat-status")).to_contain_text("Chat stopped")
                    page.evaluate("window.resumeChatResponse()")
                    expect(page.get_by_role("heading", name="Conversation", exact=True)).to_be_hidden()
                    assert page.evaluate("sessionStorage.getItem('tix-agent-chat')") is None
                elif scope == "one":
                    suspend_response(page, "/listener-pairings/enqueue", {"state":"queued"})
                    composer.fill("Message being sent")
                    page.get_by_role("button", name="Send message").click()
                    expect(page.locator("html")).to_have_attribute(
                        "data-chat-test-pending", "/listener-pairings/enqueue")
                    expect(page.locator("#chat-target")).to_be_disabled()
                    expect(page.locator("#chat-branch")).to_be_disabled()
                    composer.fill("A later draft")
                    page.evaluate("window.resumeChatResponse()")
                    expect(page.locator("#chat-target")).to_be_enabled()
                    expect(composer).to_have_value("A later draft")
                    stop.click()
                    expect(page.locator("#chat-status")).to_contain_text("Chat stopped")
                else:
                    stop.click()
                    expect(page.locator("#chat-status")).to_contain_text("Chat stopped")
                    if simulated:
                        assert process.wait(timeout=10) == 0
            finally:
                already_exited = process.poll()
                if already_exited is None:
                    process.terminate()
                _, diagnostic = process.communicate(timeout=10)
                if already_exited:
                    print(f"Listener exited during {scope}: {diagnostic.strip()}", flush=True)

        page.evaluate("""account => sessionStorage.setItem('tix-agent-chat', JSON.stringify({
          account, pairing: 'a'.repeat(64), session: 'expired-session', expires: 1,
          projects: {work:['/task/']},
        }))""", human)
        page.get_by_role("button", name="Connect browser signer").click()
        expect(page.locator("#chat-status")).to_contain_text("Chat session expired")
        expect(page.get_by_role("heading", name="Conversation", exact=True)).to_be_hidden()
        assert page.evaluate("sessionStorage.getItem('tix-agent-chat')") is None

        # Browser response fencing is verified independently of backend admission.
        page.get_by_role("button", name="Connect browser signer").click()
        page.evaluate("location.hash = 'listener=' + 'a'.repeat(64) + '&ticket=fixture&code=' + 'b'.repeat(32)")
        expect(page.get_by_role("textbox", name="Listener code")).to_have_value("")
        page.get_by_role("textbox", name="Listener code").fill("b" * 32)
        suspend_response(page, "/listener-pairings/claim", {"state":"paired","expires_at":4102444800})
        page.get_by_role("button", name="Confirm matching code").click()
        expect(page.locator("html")).to_have_attribute(
            "data-chat-test-pending", "/listener-pairings/claim")
        page.route("**/passkeys/logout", lambda route: route.fulfill(status=503), times=1)
        page.get_by_role("button", name="Sign out").click()
        expect(page.get_by_role("textbox", name="Listener code")).to_be_hidden()
        expect(page.locator("#message")).to_contain_text("503")
        page.evaluate("window.resumeChatResponse()")
        expect(page.get_by_role("button", name="Stop chat")).to_be_hidden()
        assert page.evaluate("sessionStorage.getItem('tix-agent-chat')") is None
        page.get_by_role("button", name="Sign out").click()
        expect(page.locator("#session")).not_to_contain_text(human)

        assert not leaked, "private fixture key left the browser signer"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=["sqlite", "workerd"], required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--profile", action="store_true")
    parser.add_argument("--qualification", action="store_true")
    args = parser.parse_args()
    if args.qualification and (args.cli is None):
        parser.error("qualification requires --cli")
    host = partial(native, executable=args.native) if args.host == "sqlite" else (
        partial(worker, config=args.worker_config) if args.worker_config else suite_worker())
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
            if args.cli:
                with TemporaryDirectory() as fixture:
                    exercise_signed_chat(browser, origin, args.cli, Path(fixture).resolve(), args.profile, args.qualification)

    if args.qualification:
        print("HAC17: paired chat", flush=True)
