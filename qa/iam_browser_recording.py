"""Record synthetic media in Chrome and attach it through the signed browser archive."""
import argparse
from contextlib import nullcontext
from functools import partial
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from playwright.sync_api import expect, sync_playwright

from iam_browser import fetch, install_browser_signer, principal, signature
from iam_passkeys import local_origin
from run import native, worker
from signing import build_signer
from workspace_artifacts import workerd_config


# Camera is Chromium's fake camera. Audio always comes from a generated tone.
SYNTHETIC_DEVICES = """() => {
  const realGet = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
  const recorder = window.MediaRecorder;
  window.MediaRecorder = class extends recorder {
    constructor(...args) { super(...args); window.activeRecorder = this; }
  };
  window.captureRequests = 0;
  window.revokedPreviews = [];
  const revoke = URL.revokeObjectURL.bind(URL);
  URL.revokeObjectURL = url => { window.revokedPreviews.push(url); revoke(url); };
  window.captureTracks = [];
  navigator.mediaDevices.getUserMedia = async ({video}) => {
    window.captureRequests++;
    if (window.denyCapture) throw new DOMException("denied", "NotAllowedError");
    const context = new AudioContext();
    const tone = context.createOscillator();
    const output = context.createMediaStreamDestination();
    tone.connect(output);
    tone.start();
    await context.resume();
    const camera = video ? await realGet({video:true,audio:false}) : new MediaStream();
    const stream = new MediaStream([...camera.getTracks(), ...output.stream.getTracks()]);
    window.captureTracks = stream.getTracks();
    const stop = stream.getAudioTracks()[0].stop.bind(stream.getAudioTracks()[0]);
    stream.getAudioTracks()[0].stop = () => { stop(); context.close(); };
    if (window.holdCapture) await new Promise(resolve => window.releaseCapture = resolve);
    return stream;
  };
}"""


def exercise(browser, origin):
    signer = build_signer()
    context = browser.new_context()
    page = context.new_page()
    page.add_init_script("(" + SYNTHETIC_DEVICES + ")()")
    account = principal(signer, origin, 3)
    install_browser_signer(page, signer, origin, account, 3, "/")
    fetch(context, signer, origin, "POST", "/v1/deployment/epochs",
          {"id":"recording","recipient":account}, actor=1, status=201)
    fetch(context, signer, origin, "POST", "/projects/capture/bootstrap", actor=3, status=201)
    fetch(context, signer, origin, "POST", "/projects/capture/nodes",
          {"id":"ticket","path":"/task/capture/","title":"Recording destination"}, actor=3, status=201)
    response = page.goto(origin + "/v1/artifact-links")
    assert response.ok and "media-src blob:" in response.headers["content-security-policy"]
    panel = page.get_by_role("region",name="Attachments",exact=True)
    panel.get_by_label("Source project").fill("capture")
    panel.get_by_label("Ticket",exact=True).check()
    panel.get_by_label("Ticket project").fill("capture")
    panel.get_by_label("Ticket ID").fill("ticket")
    panel.get_by_label("Source type").select_option("recording")
    consent = panel.get_by_label("Keep the original",exact=False)
    expect(consent).not_to_be_checked()
    fetch(context,signer,origin,"POST","/v1/deployment/roles",{
        "id":"project-reader","parent_id":"recording","recipient":principal(signer,origin,4),
        "project":"capture","role":"viewer",
    },actor=3,status=201)
    expect(panel.get_by_role("button",name="Attach object")).to_be_disabled()
    assert page.evaluate("window.captureRequests") == 0
    urls = []
    page.on("request", lambda request: urls.append(request.url))
    archive_replies = []
    page.on("response", lambda reply: archive_replies.append(
        (reply.request.method, reply.url.removeprefix(origin), reply.status)
    ) if "/artifact" in reply.url else None)
    start = panel.get_by_role("button",name="Start recording")
    stop = panel.get_by_role("button",name="Stop recording")
    discard = panel.get_by_role("button",name="Discard recording")
    indicator = panel.locator("[data-record-status]")
    preview = panel.locator("video")
    tracks_stopped = "() => window.captureTracks.every(track => track.readyState === 'ended')"

    page.evaluate("window.denyCapture = true")
    start.click()
    expect(indicator).to_contain_text("permission was denied")
    page.evaluate("window.denyCapture = false")

    page.evaluate("window.holdCapture = true")
    start.click()
    expect(indicator).to_contain_text("Waiting for browser permission")
    page.wait_for_function("window.releaseCapture !== undefined")
    discard.click()
    page.evaluate("window.holdCapture = false; window.releaseCapture()")
    page.wait_for_function(tracks_stopped)

    start.click()
    expect(indicator).to_contain_text("Recording microphone")
    page.evaluate("""() => {
      window.captureTracks[0].stop();
      window.captureTracks[0].dispatchEvent(new Event("ended"));
    }""")
    expect(indicator).to_contain_text("device became unavailable")
    expect(preview).to_be_hidden()

    start.click()
    expect(indicator).to_contain_text("Recording microphone")
    page.evaluate("""() => {
      window.activeRecorder.dispatchEvent(new BlobEvent("dataavailable",
        {data:new Blob([new Uint8Array(8 * 1024 * 1024 + 1)])}));
    }""")
    expect(indicator).to_contain_text("exceeded 8 MiB")
    expect(preview).to_be_hidden()
    page.wait_for_function(tracks_stopped)

    start.click()
    expect(indicator).to_contain_text("Recording microphone")
    page.evaluate("dispatchEvent(new PageTransitionEvent('pagehide'))")
    page.wait_for_function(tracks_stopped)
    assert not any("/artifact-uploads/" in url for url in urls)

    for visual in (False, True):
        panel.get_by_label("Recording type").select_option("video" if visual else "audio")
        started = perf_counter()
        start.click()
        expect(indicator).to_contain_text("Recording camera" if visual else "Recording microphone")
        page.wait_for_function(
            """() => window.activeRecorder && document.querySelector('[data-stop-record]').hidden === false
              && window.captureTracks.some(track => track.readyState === "live")"""
        )
        # A fixed recording window produces enough samples for both MP4 tracks.
        page.wait_for_timeout(1200)
        stop.click()
        expect(preview).to_be_visible()
        page.wait_for_function("document.querySelector('video').readyState >= 1")
        assert (preview.evaluate("(video) => video.videoWidth") > 0) == visual
        page.wait_for_function(tracks_stopped)
        blob_url = preview.get_attribute("src")
        expect(consent).not_to_be_checked()
        if not visual:
            panel.get_by_role("button",name="Attach object").click()
            expect(panel.get_by_role("alert")).to_contain_text("Consent to retain")
            assert not any("/artifact-uploads/" in url for url in urls)
        consent.check()
        if not visual:
            pending = []
            page.route("**/artifact-uploads/*/chunks/0", pending.append, times=1)
            with page.expect_request("**/artifact-uploads/*/chunks/0"):
                panel.get_by_role("button",name="Attach object").click()
            page.wait_for_function("document.querySelector('workspace-attachments progress').hidden === false")
            expect(panel.get_by_label("Source type")).to_be_disabled(timeout=1000)
            page.locator("workspace-attachments").evaluate("(component) => component.closeCapture()")
            assert pending
            pending.pop().fulfill(status=503)
            expect(panel.get_by_role("alert")).to_contain_text("503")
            expect(preview).to_be_visible()
            assert preview.get_attribute("src") == blob_url
        panel.get_by_role("button",name="Attach object").click()
        progress = panel.locator("[data-progress]")
        try:
            expect(progress).to_contain_text("Attached archive object", timeout=15000)
        except AssertionError as error:
            raise AssertionError((panel.get_by_role("alert").inner_text(), archive_replies)) from error
        artifact = progress.inner_text().removesuffix(".").rsplit(" ",1)[1]
        metadata = fetch(context,signer,origin,"GET",f"/projects/capture/artifacts/{artifact}",actor=3)
        assert metadata["media"]["format"] == "video/mp4"
        assert metadata["media"]["sensitive"] is True
        assert bool(metadata["media"]["width"]) == visual, metadata
        catalog = fetch(context,signer,origin,"GET",f"/projects/capture/artifacts/{artifact}",actor=4)
        assert "location" not in catalog["media"] and "capture_time" not in catalog["media"]
        chunk = f"/projects/capture/artifacts/{artifact}/chunks/0"
        fetch(context,signer,origin,"GET",chunk,actor=4,status=404)
        downloaded = context.request.get(origin + chunk, headers={
            "Authorization":signature(signer,origin,"GET",chunk,None,3),
        })
        assert downloaded.ok and sha256(downloaded.body()).hexdigest() == metadata["sha256"]
        assert 0 < metadata["size"] <= 8 * 1024 * 1024
        expect(preview).to_be_hidden()
        assert page.evaluate("(url) => window.revokedPreviews.includes(url)", blob_url)
        print(f"{'video+audio' if visual else 'audio'}: {metadata['size']} bytes in {perf_counter()-started:.3f}s")

    panel.get_by_label("Source type").select_option("file")
    panel.get_by_label("File",exact=True).set_input_files({
        "name":"retry.txt", "mimeType":"text/plain", "buffer": b"regular file retry",
    })
    pending = []
    page.route("**/artifact-uploads/*/chunks/0", pending.append, times=1)
    with page.expect_request("**/artifact-uploads/*/chunks/0"):
        panel.get_by_role("button",name="Attach object").click()
    page.evaluate("dispatchEvent(new PageTransitionEvent('pagehide'))")
    assert pending
    pending.pop().continue_()
    expect(panel.locator("[data-progress]")).to_contain_text("Attached archive object")

    # Reveal the chat workspace without launching a listener. Exercise the real
    # close button and the reset event used by logout and expiration.
    assert page.goto(origin + "/v1/deployment/request").ok
    toggle = page.get_by_role("button",name="Agent chat",exact=True)
    toggle.click()
    page.locator("#chat-active").evaluate("(panel) => { panel.hidden = false; }")
    chat = page.locator("#chat-attachments")
    chat.get_by_label("Source type").select_option("recording")
    chat.get_by_role("button",name="Start recording").click()
    expect(chat.locator("[data-record-status]")).to_contain_text("Recording microphone")
    toggle.click()
    page.wait_for_function(tracks_stopped)
    toggle.click()
    chat.get_by_role("button",name="Start recording").click()
    expect(chat.locator("[data-record-status]")).to_contain_text("Recording microphone")
    page.evaluate("dispatchEvent(new Event('tix-chat-reset'))")
    page.wait_for_function(tracks_stopped)
    assert chat.get_by_label("Source type").input_value() == "file"

    fallback = browser.new_page(viewport={"width":390,"height":844},is_mobile=True,has_touch=True)
    fallback.add_init_script("window.MediaRecorder = undefined")
    assert fallback.goto(origin + "/v1/artifact-links").ok
    fallback.get_by_label("Source type").select_option("recording")
    fallback.get_by_role("button",name="Start recording").click()
    expect(fallback.get_by_text("This browser cannot record MP4.",exact=False)).to_be_visible()
    fallback.get_by_label("Source type").select_option("file")
    expect(fallback.get_by_label("File",exact=True)).to_be_visible()
    assert fallback.evaluate("document.documentElement.scrollWidth <= innerWidth")
    fallback.close()
    context.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host",required=True,choices=["sqlite","workerd"])
    parser.add_argument("--native",type=Path)
    parser.add_argument("--worker-config",type=Path)
    args = parser.parse_args()
    settings = (workerd_config() if args.host == "workerd" and not args.worker_config
                else nullcontext(args.worker_config))
    with TemporaryDirectory() as state, TemporaryDirectory() as archive, settings as config:
        host = (partial(native,executable=args.native,environment={"TIXOLOGY_LOCAL_CI_ARCHIVE_DIR":archive})
                if args.host == "sqlite" else partial(worker,config=config))
        with local_origin(host,Path(state)) as origin, sync_playwright() as playwright:
            with playwright.chromium.launch(channel="chrome",args=[
                "--use-fake-device-for-media-stream",
                "--use-fake-ui-for-media-stream",
                "--autoplay-policy=no-user-gesture-required",
            ]) as browser:
                exercise(browser,origin)
