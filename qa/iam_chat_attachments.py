"""Verify the reusable workspace attachment controls in Chrome."""
import argparse
from contextlib import nullcontext
from os import environ
from time import perf_counter
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright

from iam_browser import fetch, install_browser_signer, principal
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
    panel.get_by_label("Archive object ID").fill(artifact)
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
    assert request("GET", "/projects/archive/artifact-uploads/quota")["reserved_bytes"] == 0
    assert request("GET", "/projects/archive/tasks/ready") == []
    if profile:
        print(f"{len(source)} bytes, two destinations and one lost reply reconciled in {elapsed:.3f}s", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=["sqlite", "workerd"], required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--profile", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory() as state, TemporaryDirectory() as archive:
        config = nullcontext() if args.host == "sqlite" else workerd_config()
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
