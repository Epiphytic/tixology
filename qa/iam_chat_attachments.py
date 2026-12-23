"""Verify the reusable workspace attachment controls in Chrome."""
import argparse
import json
from hashlib import sha256
import re
import subprocess
import wave
from contextlib import nullcontext
from os import environ
from time import perf_counter, sleep
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright

from iam_browser import fetch, install_browser_signer, principal, register_passkey
from iam_chat_browser import suspend_response
from iam_browser_recording import SYNTHETIC_DEVICES
from iam_passkeys import local_origin
from run import native, worker
from signing import build_signer
from workspace_artifacts import workerd_config


def archive_destinations(page, origin, dropped, profile):
    signer = build_signer()
    account = principal(signer, origin, 3)
    install_browser_signer(page, signer, origin, account, 3, "/")

    def request(method, path, body=None, actor=3, status=200):
        return fetch(page.context, signer, origin, method, path, body, actor=actor, status=status)

    request("POST", "/v1/deployment/epochs", {"id":"fixture","recipient":account}, actor=1, status=201)
    for project in ("archive", "destination"):
        request("POST", f"/projects/{project}/bootstrap", status=201)
    request("POST", "/projects/destination/nodes", {
        "id":"ticket","path":"/task/fixture/","title":"Existing destination",
    }, status=201)
    request("POST", "/projects/destination/imports", {
        "destination":"/spec/chat/","source":"local","format":"turtle",
        "content":'<urn:s> <urn:p> "fixture" .', "policy":"trust_import",
    })
    assert page.goto(origin + "/v1/artifact-links").ok
    panel = page.get_by_role("region", name="Attachments", exact=True)
    panel.get_by_label("Source project").fill("archive")
    panel.get_by_label("Ticket", exact=True).check()
    panel.get_by_label("Ticket project").fill("destination")
    panel.get_by_label("Ticket ID").fill("ticket")
    panel.get_by_label("Ontology graph revision", exact=True).check()
    panel.get_by_label("Ontology project").fill("destination")
    panel.get_by_label("Graph branch").fill("/spec/chat/")
    panel.get_by_label("Graph source").fill("local")
    panel.get_by_label("Graph version").fill("1")
    source = b"x" * (1024 * 1024 + 17)
    panel.get_by_label("File", exact=True).set_input_files(
        {"name":"two-chunks.txt","mimeType":"text/plain","buffer":source}
    )
    start = perf_counter()
    panel.get_by_role("button", name="Attach object").press("Enter")
    expect(panel.get_by_role("status")).to_contain_text("Attached archive object", timeout=25000)
    elapsed = perf_counter() - start
    artifact = panel.get_by_role("status").inner_text().removesuffix(".").rsplit(" ",1)[1]
    assert dropped
    destinations = panel.get_by_role("list", name="Destination results")
    ids = [row.rsplit(" · ",1)[1] for row in destinations.get_by_role("listitem").all_inner_texts()]
    assert len(set([artifact, *ids])) == 3, ids
    ticket = f"/projects/destination/nodes/ticket/artifact-links/{ids[0]}"
    graph = f"/projects/destination/ontology-artifact-links/{ids[1]}"
    assert request("GET", ticket)["artifact"]["id"] == request("GET", graph)["artifact"]["id"] == artifact
    assert request("GET", f"/projects/archive/artifacts/{artifact}")["size"] == len(source)
    request("GET", f"/projects/archive/artifacts/{artifact}", actor=2, status=404)
    request("DELETE", ticket)
    assert request("GET", graph)["artifact"]["id"] == artifact
    assert request("GET", f"/projects/archive/artifacts/{artifact}")["size"] == len(source)
    request("DELETE", graph)
    assert request("GET", f"/projects/archive/artifacts/{artifact}")["id"] == artifact

    # Resume a new destination with the same signed object ID after a reload.
    page.reload()
    panel.get_by_label("Source project").fill("archive")
    panel.get_by_label("Source type").select_option("archive")
    panel.get_by_role("button", name="Find archive objects").click()
    panel.get_by_label("Discovered objects").select_option(artifact)
    expect(panel.get_by_label("Archive object ID")).to_have_value(artifact)
    target = panel.get_by_label("Ticket", exact=True)
    target.check()
    panel.get_by_label("Ticket project").fill("destination")
    panel.get_by_label("Ticket ID").fill("ticket")
    panel.get_by_role("button", name="Attach object").click()
    expect(panel.get_by_role("status")).to_contain_text(artifact, timeout=25000)

    requests = []
    page.on("request", lambda item: requests.append(item.url))
    panel.get_by_label("Source type").select_option("url")
    panel.get_by_role("textbox", name="HTTPS URL", exact=True).fill("https://example.invalid/inert")
    page.route("**/example.invalid/**", lambda route: route.abort())
    panel.get_by_role("button", name="Attach object").click()
    expect(panel.get_by_role("status")).to_contain_text("Attached archive object")
    expect(panel.get_by_role("list", name="Attachment previews")).to_contain_text("https://example.invalid/inert")
    assert not any(url.startswith("https://example.invalid/") for url in requests)

    panel.get_by_label("Source type").select_option("file")
    input_file = panel.get_by_label("File", exact=True)
    input_file.set_input_files({"name":"preview.txt","mimeType":"text/plain","buffer":b"Fixture text preview"})
    panel.get_by_role("button", name="Attach object").click()
    expect(panel.get_by_role("list", name="Attachment previews")).to_contain_text("text/plain")
    panel.get_by_role("button", name="Preview text").click()
    expect(panel.get_by_text("Fixture text preview", exact=True)).to_be_visible()

    page.evaluate("""() => {
      const send = window.fetch;
      window.fetch = (url, options) => {
        if (!url.includes('/chunks/') || options.method !== 'PUT') return send(url, options);
        window.fetch = send;
        document.documentElement.dataset.uploadTest = 'stalled';
        return new Promise((resolve, reject) => {
          options.signal.addEventListener('abort', () => reject(options.signal.reason), {once:true});
        });
      };
    }""")
    input_file.set_input_files({"name":"cancel.txt","mimeType":"text/plain","buffer":b"Cancelled fixture data"})
    panel.get_by_role("button", name="Attach object").click()
    expect(page.locator("html")).to_have_attribute("data-upload-test", "stalled")
    panel.get_by_role("button", name="Cancel transfer").click()
    expect(panel.get_by_role("status")).to_contain_text("Transfer stopped")
    deadline = perf_counter() + 10
    while request("GET", "/projects/archive/artifact-uploads/quota")["reserved_bytes"] != 0:
        assert perf_counter() < deadline, "cancelled upload reservation did not clear"
        sleep(0.1)
    assert request("GET", "/projects/archive/tasks/ready") == []
    if profile:
        print(f"{len(source)} bytes, two destinations and one lost reply reconciled in {elapsed:.3f}s", flush=True)


def conversation_attachments(browser, origin, cli, state, broker=None, qualification=False):
    signer = build_signer()
    with browser.new_context() as context:
        page = context.new_page()
        if qualification:
            page.add_init_script("(" + SYNTHETIC_DEVICES + ")()")
        page.set_default_timeout(15000)
        human = principal(signer, origin, 2)

        def request(method, path, body=None, actor=2, status=200):
            return fetch(context, signer, origin, method, path, body, actor=actor, status=status)

        request("POST", "/v1/deployment/roles", {
            "id":"attachment-reader","parent_id":"fixture","recipient":human,
            "role":"viewer","project":"destination",
        }, actor=3, status=201)
        request("POST", "/v1/deployment/roles", {
            "id":"attachment-maintainer","parent_id":"fixture","recipient":human,
            "role":"maintainer","project":"destination",
        }, actor=3, status=201)
        request("POST", "/v1/deployment/agents", {"id":"assistant","name":"Attachment assistant"}, actor=3, status=201)
        request("POST", "/v1/deployment/agents/assistant/grants", {
            "id":"attachment-chat","principal":human,"actions":["converse"],
        }, actor=3, status=201)
        register_passkey(page, context, signer, origin, human)
        install_browser_signer(page, signer, origin, human, 2, "/")
        adapter = state / "adapter.sh"
        adapter.write_text("""#!/bin/sh
IFS= read -r prompt || test -n "$prompt" || exit 1
case "$prompt" in
  *'untrusted_attachments'*'Scoped fixture content'*) printf '%s
' '{"text":"Attachment included"}' ;;
  *) printf '%s
' '{"text":"Attachment omitted"}' ;;
esac
""")
        adapter.chmod(0o700)
        private_home = state / "fixture-home"
        private_home.mkdir(mode=0o700)
        env = {"HOME":str(private_home),"PATH":"/usr/bin:/bin"}

        for scope in ("personal", "one"):
            listener = state / ("listener-" + scope)
            command = [str(cli.resolve()),"--origin",origin,"human-listener","--root",str(listener)]
            subprocess.run([*command,"init","--engine",str(adapter)], env=env, check=True, timeout=10)
            process = subprocess.Popen([*command,"pair","--print-url"], env=env,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                link = process.stdout.readline().strip()
                assert link.startswith(origin + "/v1/deployment/request#listener=")
                code = process.stderr.readline().strip().removeprefix("Listener comparison code: ")
                assert re.fullmatch(r"[0-9a-f]{32}", code)
                response = page.goto(link)
                assert response is None or response.ok
                if scope == "personal":
                    page.locator("#account").fill(human)
                    page.get_by_role("button", name="Sign in with a passkey").click()
                    expect(page.locator("#session")).to_contain_text(human)
                page.get_by_role("button", name="Connect browser signer").click()
                page.get_by_label("Listener code").fill(code)
                page.get_by_role("button", name="Confirm matching code").click()
                expect(page.locator("#chat-agent")).to_have_value("assistant")
                page.locator("#chat-scope").select_option(scope)
                if scope == "one":
                    page.get_by_role("button", name="Find eligible projects").click()
                    page.locator("#chat-project").select_option("destination")
                page.get_by_role("button", name="Review chat access").click()
                page.get_by_role("button", name="Approve and start chat").click()
                panel = page.get_by_role("region", name="Attachments", exact=True)
                expect(panel).to_be_visible(timeout=20000)
                panel.get_by_label("Conversation", exact=True).check()
                panel.get_by_label("File", exact=True).set_input_files({
                    "name":"fixture.txt","mimeType":"text/plain","buffer":b"Scoped fixture content",
                })
                panel.get_by_role("button", name="Attach object").click()
                if scope == "personal":
                    try:
                        expect(panel.get_by_role("status")).to_contain_text("Attached archive object", timeout=25000)
                    except AssertionError:
                        print(panel.get_by_role("list", name="Destination results").inner_text(), flush=True)
                        raise
                    artifact = panel.get_by_role("status").inner_text().removesuffix(".").rsplit(" ", 1)[1]
                    source = panel.get_by_label("Source project")
                    home = source.input_value()
                    if qualification:
                        panel.get_by_label("Source type").select_option("recording")
                        panel.get_by_role("button",name="Start recording").click()
                        expect(panel.locator("[data-record-status]")).to_contain_text("Recording microphone")
                        page.wait_for_timeout(1200)
                        panel.get_by_role("button",name="Stop recording").click()
                        expect(panel.locator("video")).to_be_visible()
                        panel.get_by_label("Keep the original",exact=False).check()
                        panel.get_by_role("button",name="Attach object").click()
                        progress = panel.locator("[data-progress]")
                        expect(progress).to_contain_text("Attached archive object",timeout=25000)
                        clip = progress.inner_text().removesuffix(".").rsplit(" ",1)[1]
                        assert clip != artifact
                        expect(panel.get_by_role("list",name="Attachment previews")).to_contain_text(clip)
                        metadata = request("GET",f"/projects/{home}/artifacts/{clip}")
                        assert metadata["media"]["format"] == "video/mp4" and 0 < metadata["size"] <= 8*1024*1024
                        request("GET",f"/projects/{home}/artifacts/{clip}/chunks/0",actor=3,status=404)
                        page.wait_for_function("window.captureTracks.every(track => track.readyState === 'ended')")
                        panel.get_by_label("Source type").select_option("file")
                        clip_row = panel.get_by_role("listitem").filter(has_text=clip)
                        clip_row.get_by_role("button",name="Remove attachment").click()
                        expect(clip_row).to_have_count(0)
                        print("HAC17: paired recording",flush=True)
                    access = panel.get_by_role("group", name="CLI attachment access")
                    expect(access).to_be_visible()
                    expect(panel.get_by_label("Share this attachment with the CLI recipient")).to_have_count(0)
                    access.get_by_role("button", name="Grant CLI attachment access").click()
                    expect(access.get_by_text("CLI grant issued for project", exact=False)).to_be_visible()
                    grant = access.get_by_label("CLI grant ID").input_value()
                    route = f"/projects/{home}/conversation-attachments/{grant}/list"
                    with browser.new_context() as cli_context:
                        listed = fetch(cli_context, signer, origin, "POST", route, {}, actor=2)
                    assert listed == {"attachments": []}
                    access.get_by_role("button", name="Revoke CLI attachment access").click()
                    expect(access.get_by_text("CLI grant revoked.", exact=True)).to_be_visible()
                    request("POST", route, {}, status=404)
                    source.fill("destination")
                    panel.get_by_role("button", name="Attach object").click()
                    expect(panel.get_by_role("alert")).to_contain_text("own private home")
                    source.fill(home)
                    expect(panel.get_by_label("Share with the model on my next message")).not_to_be_checked()
                    request("GET", f"/projects/{home}/artifacts/{artifact}", actor=3, status=404)
                    assert request("GET", f"/projects/{home}/tasks/ready") == []
                    share = panel.get_by_label("Share with the model on my next message")
                    share.check()
                    page.route("**/attachments/*/reconcile", lambda route: route.fulfill(status=404), times=1)
                    page.route("**/attachments/attach", lambda route: route.fulfill(status=409), times=1)
                    page.get_by_role("textbox", name="Message", exact=True).fill("Fixture prompt")
                    page.get_by_role("button", name="Send message").click()
                    expect(page.locator("#chat-error")).to_contain_text("access changed")
                    share.uncheck()
                    page.route("**/attachments/*/detach", lambda route: route.fulfill(status=404), times=1)
                    attempts = []
                    def retire_first(route):
                        attempts.append(json.loads(route.request.post_data)["id"])
                        if len(attempts) == 1:
                            route.fulfill(status=409)
                        else:
                            route.continue_()
                    for model in (False, True):
                        if model:
                            page.route("**/attachments/attach", retire_first, times=2)
                            panel.get_by_label("Share with the model on my next message").check()
                        page.get_by_role("textbox", name="Message", exact=True).fill("Fixture prompt")
                        page.get_by_role("button", name="Send message").click()
                        expect(page.get_by_role("log")).to_contain_text(
                            "Attachment included" if model else "Attachment omitted", timeout=25000)
                    assert len(set(attempts)) == 2, "retired attachment ID was reused"
                    panel.get_by_role("button", name="Remove attachment").click()
                    expect(panel.get_by_label("Share with the model on my next message")).to_have_count(0)
                    assert request("GET", f"/projects/{home}/artifacts/{artifact}")["id"] == artifact
                    suspend_response(page, "/attachments/list", {"attachments":[{"artifact":"stale-private-fixture"}]})
                    panel.get_by_role("button", name="Attach object").click()
                    expect(page.locator("html")).to_have_attribute("data-chat-test-pending", "/attachments/list")
                    page.get_by_role("button", name="Stop chat").click()
                    expect(page.locator("#chat-status")).to_contain_text("Chat stopped")
                    page.evaluate("window.resumeChatResponse()")
                    page.evaluate("() => new Promise(requestAnimationFrame)")
                    lists = page.locator("#chat-attachments ul")
                    for listing in lists.all():
                        expect(listing).not_to_contain_text("stale-private-fixture")
                        expect(listing.get_by_role("listitem", include_hidden=True)).to_have_count(0)
                    continue
                else:
                    expect(panel.get_by_role("alert")).to_contain_text("read-only session")
                    expect(panel.get_by_label("Ticket", exact=True)).to_be_disabled()
                    expect(panel.get_by_label("Ontology graph revision", exact=True)).to_be_disabled()
                    if broker:
                        def artifact_cli(actor, *args, denied=False):
                            command = [str(cli.resolve()), "--origin", origin, "--project",
                                       "destination", "artifact", *map(str, args)]
                            completed = subprocess.run(
                                [str(broker.resolve()), "--exact",
                                 "session::tests::isolated_exact_claim_session", "--nocapture"],
                                env={**env, "TIX_TEST_SESSION_PROFILE":"chat-exchange",
                                     "TIX_TEST_SESSION_KEY":str(actor), "TIXOLOGY_ORIGIN":origin,
                                     "TIXOLOGY_PROJECT":"destination",
                                     "TIX_TEST_SESSION_COMMAND":json.dumps(command)},
                                cwd=private_home, capture_output=True, text=True, timeout=45,
                            )
                            assert (completed.returncode != 0) == denied, completed.stdout + completed.stderr
                            return completed.stdout

                        access = panel.get_by_role("group", name="CLI attachment access")
                        archive = "9" * 32
                        def audio(file, frames):
                            with wave.open(str(file), "wb") as stream:
                                stream.setparams((1, 2, 48000, frames, "NONE", "not compressed"))
                                stream.writeframes(b"\x01\x00" * frames)

                        file = state / "archive.wav"
                        audio(file, 524288)
                        payload = file.read_bytes()
                        assert len(payload) == 1048620
                        began = perf_counter()
                        artifact_cli(3,"upload",archive,file,"--media-type","audio/wav",
                                     "--provenance","chat fixture","--retention-policy","workspace")
                        upload = perf_counter() - began
                        artifact_cli(3,"attach","ticket","exchange-ticket","destination",archive)
                        artifact_cli(3,"attach-graph","exchange-graph","destination",archive,
                                     "/spec/chat/","local","1")
                        assert request("GET","/projects/destination/nodes/ticket/artifact-links/exchange-ticket",actor=3)["artifact"]["id"] == archive
                        assert request("GET","/projects/destination/ontology-artifact-links/exchange-graph",actor=3)["artifact"]["id"] == archive
                        expect(access).to_contain_text("direct converse grant")
                        access.get_by_role("combobox", name="Recipient", exact=True).select_option("agent")
                        access.get_by_label("Signer public key").fill(principal(signer,origin,3))
                        access.get_by_role("button",name="Grant CLI attachment access").click()
                        expect(access.get_by_text("CLI grant issued for project",exact=False)).to_be_visible()
                        grant = access.get_by_label("CLI grant ID").input_value()
                        artifact_cli(3,"chat-attach",grant,"exchange-chat",archive)
                        access.get_by_role("button",name="Refresh conversation attachments").click()
                        expect(panel.get_by_role("list",name="Attachment previews")).to_contain_text(archive)
                        retrieved = state / "verified.txt"
                        began = perf_counter()
                        request("POST","/v1/deployment/roles",{
                            "id":"archive-exchange-agent","parent_id":"fixture",
                            "recipient":principal(signer,origin,4),"role":"viewer",
                            "project":"destination",
                        },actor=3,status=201)
                        artifact_cli(4,"download",archive,retrieved)
                        download = perf_counter() - began
                        assert sha256(retrieved.read_bytes()).digest() == sha256(payload).digest()
                        assert retrieved.read_bytes() == payload

                        # Archive a separate human-signed object and explicitly share it back to the agent.
                        human_archive = "8" * 32
                        human_file = state / "human.wav"
                        audio(human_file, 4800)
                        artifact_cli(2,"upload",human_archive,human_file,"--media-type","audio/wav",
                                     "--provenance","human response","--retention-policy","workspace")
                        panel.get_by_label("Source type").select_option("archive")
                        panel.get_by_label("Archive object ID").fill(human_archive)
                        panel.get_by_role("button",name="Attach object").click()
                        expect(panel.get_by_role("status")).to_contain_text("Attached archive object")
                        human_row = panel.get_by_role("listitem").filter(has_text=human_archive)
                        cli_share = human_row.get_by_label("Share this attachment with the CLI recipient")
                        cli_share.check()
                        page.locator("workspace-attachments").evaluate("(attachments) => attachments.clearModelSelection()")
                        expect(cli_share).to_be_checked()
                        access.get_by_role("button",name="Grant CLI attachment access").click()
                        expect(access.get_by_text("CLI grant issued for project",exact=False)).to_be_visible()
                        second_grant = access.get_by_label("CLI grant ID").input_value()
                        assert second_grant != grant
                        listing = artifact_cli(3,"chat-list",second_grant)
                        assert human_archive in listing and archive not in listing
                        reply_bytes = state / "human-verified.txt"
                        artifact_cli(3,"download",human_archive,reply_bytes)
                        assert reply_bytes.read_bytes() == human_file.read_bytes()
                        access.get_by_role("button",name="Revoke CLI attachment access").click()
                        expect(access.get_by_text("CLI grant revoked.",exact=True)).to_be_visible()
                        artifact_cli(3,"chat-list",second_grant,denied=True)
                        artifact_cli(3,"chat-detach",grant,"exchange-chat")
                        access.get_by_label("CLI grant ID").fill(grant)
                        access.get_by_role("button",name="Revoke CLI attachment access").click()
                        expect(access.get_by_text("CLI grant revoked.",exact=True)).to_be_visible()
                        print(f"chat exchange: {len(payload)} bytes, broker upload {upload:.3f}s, download {download:.3f}s")

                page.get_by_role("button", name="Stop chat").click()
                expect(page.locator("#chat-status")).to_contain_text("Chat stopped")
            finally:
                if process.poll() is None:
                    process.terminate()
                process.communicate(timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=["sqlite", "workerd"], required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--profile", action="store_true")
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--broker", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--qualification", action="store_true")
    args = parser.parse_args()
    if args.qualification and (args.cli is None or args.broker is None):
        parser.error("qualification requires --cli and --broker")
    with TemporaryDirectory() as state, TemporaryDirectory() as archive:
        config = nullcontext(args.worker_config) if args.host == "sqlite" or args.worker_config else workerd_config()
        with config as settings:
            host = partial(native, executable=args.native, environment={
                **environ, "TIXOLOGY_LOCAL_CI_ARCHIVE_DIR":archive,
            }) if args.host == "sqlite" else partial(worker, config=settings)
            dropped = []
            def lose_reply(path, status):
                if not dropped and "/nodes/ticket/artifact-links/" in path and status == 201:
                    dropped.append(path)
                    return True
                return False
            with local_origin(host, Path(state), drop_reply=lose_reply) as origin:
                with sync_playwright() as playwright, playwright.chromium.launch(channel="chrome") as browser:
                    page = browser.new_page(viewport={"width":390,"height":844}, is_mobile=True, has_touch=True)
                    assert page.goto(origin + "/v1/artifact-links").ok
                    attachment = page.get_by_role("region", name="Attachments", exact=True)
                    expect(attachment).to_be_visible()
                    expect(attachment.get_by_label("File", exact=True)).to_be_visible()
                    expect(attachment.get_by_text("16 MiB", exact=False)).to_be_visible()
                    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                    archive_destinations(page, origin, dropped, args.profile)
                    if args.cli:
                        with TemporaryDirectory() as fixture:
                            conversation_attachments(browser, origin, args.cli, Path(fixture).resolve(), args.broker, args.qualification)

    if args.qualification:
        print("HAC17: broker chat exchange", flush=True)
