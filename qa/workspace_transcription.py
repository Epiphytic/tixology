# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1"]
# ///
"""Signed asynchronous transcription checks with an offline WAV fixture."""
import json
import os
import argparse
import subprocess
import shlex
import signal
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import struct
import sys
from base64 import b64decode, b64encode
from pathlib import Path
from hashlib import sha256
from tempfile import TemporaryDirectory
from time import perf_counter, sleep, time
from coincurve import PrivateKey

from run import native, worker
from workspace_artifacts import OPERATOR, build_signer, signed, workerd_config
from workspace_media import mp4

PROJECT = "/projects/transcription"
SOURCE = "1" * 32
ENGINE = "a" * 64
TEXT = "Synthetic transcript from offline fixture."


def wave(seconds):
    payload = bytes([128]) * (8000 * seconds)
    return (b"RIFF" + struct.pack("<I", 36 + len(payload)) + b"WAVEfmt "
            + struct.pack("<IHHIIHH", 16, 1, 1, 8000, 8000, 1, 8)
            + b"data" + struct.pack("<I", len(payload)) + payload)


def exercise(origin, signer, cli=None):
    def send(method, path, payload=None, **options):
        return signed(origin, signer, method, PROJECT + path, payload, **options)

    src = "/artifacts/" + SOURCE
    jobs = "/transcription/jobs"
    request = {"source_id": SOURCE, "language": "en-US"}
    consent_route = src + "/transcription-consent"
    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    def audio(id):
        return send("PUT", "/artifacts/" + id, {
            "data": b64encode(wave(2)).decode(), "media_type": "audio/wav",
            "provenance": "local WAV", "retention_policy": "workspace",
        })
    media = audio(SOURCE)
    send("POST", jobs, request, expect=503)
    send("PUT", "/transcription/policy", {
        "enabled": True, "engine_digest": ENGINE, "max_seconds": 2, "max_bytes": 100_000,
        "lease_seconds": 2,
    })
    send("POST", jobs, request, expect=403)
    send("PUT", consent_route, {"allow": True})
    begin = perf_counter()
    job = send("POST", jobs, request)
    assert send("POST", jobs, {**request, "language":"en-us"})["id"] == job["id"]
    url = jobs + "/" + job["id"]
    send("POST", url + "/claim", {}, actor=2, expect=403)
    send("POST", "/grants", {
        "id": "other-transcriber", "parent_id": "root-task", "branch": "/task/",
        "recipient": PrivateKey.from_int(2).public_key_xonly.format().hex(),
        "actions": ["read", "write"], "delegable": False,
    }, expect=201)
    send("POST", url + "/claim", {}, actor=2, expect=404)
    claim = send("POST", url + "/claim", {})
    send("POST", url + "/claim", {}, expect=409)
    sleep(max(0, claim["lease_until"] - time() + .1))
    claim2 = send("POST", url + "/claim", {})
    assert claim2["generation"] > claim["generation"]
    target = "/artifacts/" + job["transcript_id"]

    def publish(generation, segments, expect=200):
        document = {"segments": segments}
        return send("PUT", target, {
            "data": b64encode(json.dumps(document).encode()).decode(),
            "media_type": "application/json", "provenance": "ignored claimant label",
            "retention_policy": "ignored claimant label",
            "transcription": {"job": job["id"], "generation": generation},
        }, expect=expect)

    good = [{"start_ms": 100, "end_ms": 1000, "text": TEXT}]
    publish(claim["generation"], good, expect=409)
    publish(claim2["generation"], [{"start_ms": 1, "end_ms": 2001, "text": TEXT}], expect=400)
    publish(claim2["generation"], good + [{"start_ms": 999, "end_ms": 1100, "text": TEXT}], expect=400)
    publish_started = perf_counter()
    published = publish(claim2["generation"], good)
    assert published["transcript_of"] == {"source_id": SOURCE, "sha256": media["sha256"]}
    assert published["retention_policy"] == media["retention_policy"]
    publish_ms = (perf_counter() - publish_started) * 1000
    assert publish(claim2["generation"], good) == published
    content = send("GET", target + "/bytes")
    document = json.loads(b64decode(content["data"]))
    assert document["segments"] == good and document["engine_digest"] == ENGINE
    assert document["source"]["id"] == SOURCE and document["language"] == "en-us"
    assert send("GET", target + "/bytes", actor=2) == content
    send("POST", "/grants/other-transcriber/revoke")
    send("GET", target + "/bytes", actor=2, expect=404)
    send("POST", "/nodes", {"id":"ticket","path":"/task/ticket/","title":"Transcript reference"}, expect=201)
    link = "/nodes/ticket/artifact-links/transcript"
    send("PUT", link, {"source_project":"transcription","artifact":job["transcript_id"],"relation":"references"}, expect=201)
    assert send("GET", link)["artifact"]["transcript_of"]["source_id"] == SOURCE
    send("PUT", "/transcription/policy", {
        "enabled": True, "engine_digest": ENGINE, "max_seconds": 4, "max_bytes": 200_000,
        "lease_seconds": 30,
    })
    assert send("POST", jobs, request)["id"] == job["id"]
    assert send("GET", target + "/bytes") == content
    send("PUT", consent_route, {"allow": False})
    send("GET", target + "/bytes", expect=404)
    send("GET", link, expect=404)
    assert b64decode(send("GET", src + "/bytes")["data"]) == wave(2)
    print(f"2-second WAV, {len(wave(2))} bytes, publication {publish_ms:.1f} ms, "
          f"full scenario with lease expiry {(perf_counter()-begin)*1000:.1f} ms")

    def policy(max_seconds, engine=ENGINE, lease=30):
        return send("PUT", "/transcription/policy", {"enabled":True,"engine_digest":engine,
                    "max_seconds":max_seconds,"max_bytes":1_000_000,"lease_seconds":lease})

    policy(4)
    candidates = ["2"*32, "3"*32]
    for candidate in candidates:
        audio(candidate)
        send("PUT", "/artifacts/" + candidate + "/transcription-consent", {"allow":True})
    barrier = Barrier(2)
    def race(candidate):
        barrier.wait()
        return send("POST", jobs, {"source_id":candidate,"language":"en"}, expect=(200,429))
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(race, candidates))
    winners = [reply for reply in outcomes if "id" in reply]
    assert len(winners) == 1, outcomes
    winner = winners[0]
    winner_url = jobs + "/" + winner["id"]
    generation = send("POST", winner_url + "/claim", {})["generation"]
    assert send("POST", winner_url + "/fail", {"generation":generation})["state"] == "retry"
    next_attempt = send("POST", winner_url + "/claim", {})["generation"]
    assert next_attempt > generation
    assert send("POST", winner_url + "/cancel", {})["state"] == "cancelled"
    send("POST", winner_url + "/claim", {}, expect=409)
    cancelled_upload = b64encode(json.dumps({"segments":good}).encode()).decode()
    send("PUT", "/artifacts/" + winner["transcript_id"], {
        "data":cancelled_upload,"media_type":"application/json","provenance":"fixture",
        "retention_policy":"fixture","transcription":{"job":winner["id"],"generation":next_attempt},
    }, expect=409)

    restarted = send("POST", winner_url + "/restart", {})
    assert restarted["id"] == winner["id"] and restarted["state"] == "queued"
    send("POST", winner_url + "/cancel", {})

    reader_owner = "7"*32
    for permission in ("read", "write"):
        send("POST", "/grants", {"id":"source-owner-"+permission,"parent_id":"root-task",
            "branch":"/task/","recipient":PrivateKey.from_int(2).public_key_xonly.format().hex(),
            "actions":[permission],"delegable":False}, expect=201)
    send("PUT", "/artifacts/" + reader_owner, {"data":b64encode(wave(2)).decode(),
        "media_type":"audio/wav","provenance":"fixture","retention_policy":"workspace"}, actor=2)
    reader_consent = "/artifacts/" + reader_owner + "/transcription-consent"
    send("PUT", reader_consent, {"allow":True}, actor=2)
    send("POST", "/grants/source-owner-write/revoke")
    send("PUT", reader_consent, {"allow":False}, actor=2)

    # Failure and revocation must preserve an existing capture timestamp.
    video = "4"*32
    video_url = "/artifacts/" + video
    send("PUT", video_url, {"data":b64encode(mp4()).decode(),"media_type":"video/mp4",
        "provenance":"fixture","retention_policy":"workspace","media_options":{
            "retain_location":True,"display_location":True,"capture_time":True}})
    capture = send("GET", video_url + "/capture")
    send("POST", jobs, {"source_id":video,"language":"en"}, expect=403)
    send("PUT", video_url + "/transcription-consent", {"allow":True})
    video_job = send("POST", jobs, {"source_id":video,"language":"en"})
    video_job_url = jobs + "/" + video_job["id"]
    video_generation = send("POST", video_job_url + "/claim", {})["generation"]
    send("POST", video_job_url + "/fail", {"generation":video_generation})
    next_attempt = send("POST", video_job_url + "/claim", {})["generation"]
    send("PUT", video_url + "/transcription-consent", {"allow":False})
    send("POST", video_job_url + "/check", {"generation":next_attempt}, expect=403)
    assert send("GET", video_url + "/capture") == capture

    send("PUT", video_url + "/transcription-consent", {"allow":True})
    protected_job = send("POST", jobs, {"source_id":video,"language":"en"})
    protected_attempt = send("POST", jobs + "/" + protected_job["id"] + "/claim", {})
    protected_url = "/artifacts/" + protected_job["transcript_id"]
    protected = send("PUT", protected_url, {
        "data":cancelled_upload,"media_type":"application/json","provenance":"fixture",
        "retention_policy":"fixture","transcription":{"job":protected_job["id"],"generation":protected_attempt["generation"]},
    })
    assert protected["media"]["sensitive"]
    send("POST", "/grants", {"id":"transcript-reader","parent_id":"root-task","branch":"/task/",
        "recipient":PrivateKey.from_int(3).public_key_xonly.format().hex(),"actions":["read"],"delegable":False}, expect=201)
    send("GET", protected_url + "/bytes", actor=3, expect=404)
    send("GET", protected_url + "/bytes")
    assert send("GET", video_url + "/capture") == capture

    policy(6, lease=1)
    elapsed_source = "8"*32
    audio(elapsed_source)
    send("PUT", "/artifacts/" + elapsed_source + "/transcription-consent", {"allow":True})
    elapsed_job = send("POST", jobs, {"source_id":elapsed_source,"language":"en"})
    elapsed_url = jobs + "/" + elapsed_job["id"]
    for retry in range(3):
        attempt = send("POST", elapsed_url + "/claim", {})
        sleep(max(0, attempt["lease_until"] - time() + .1))
    # The exhausted attempt releases budget even before its owner observes it.
    free = "a"*32
    audio(free)
    send("PUT", "/artifacts/" + free + "/transcription-consent", {"allow":True})
    reused = send("POST", jobs, {"source_id":free,"language":"en"})
    assert send("GET", elapsed_url)["state"] == "failed"
    send("POST", jobs + "/" + reused["id"] + "/cancel", {})
    assert send("POST", elapsed_url + "/restart", {})["state"] == "queued"
    assert send("POST", jobs, {"source_id":elapsed_source,"language":"en"})["id"] == elapsed_job["id"]
    send("POST", elapsed_url + "/cancel", {})
    send("GET", protected_url + "/bytes")

    if cli:
        env = {**os.environ, "TIXOLOGY_ORIGIN":origin, "TIXOLOGY_PROJECT":"transcription",
               "TIXOLOGY_SECRET_KEY":f"{1:064x}"}
        cli = cli.resolve()
        def command(*words):
            with TemporaryDirectory() as directory:
                isolated = {**env, "HOME":directory, "XDG_STATE_HOME":directory, "XDG_CONFIG_HOME":directory}
                return subprocess.check_output(
                    [str(cli), "transcription", *words], cwd=directory, env=isolated, text=True,
                ).strip()

        policy(12, command("fixture-digest"))
        fixture = "5"*32
        audio(fixture)
        command("consent", fixture, "--allow")
        fixture_job = json.loads(command("start", fixture, "--language", "en"))
        fixture_artifact = json.loads(command("run", fixture_job["id"], "--fixture"))
        assert json.loads(command("read", fixture_artifact["id"]))["segments"][0]["text"] == TEXT

        with TemporaryDirectory() as temporary:
            adapter = Path(temporary) / "adapter"
            local_output = json.dumps({"segments":[{"start_ms":0,"end_ms":100,"text":"Local adapter test."}]})
            adapter.write_text(
                "#!/bin/sh\n"
                'test -z "$TIXOLOGY_SECRET_KEY" || exit 1\n'
                f'test "$0" != {shlex.quote(str(adapter))} || exit 1\n'
                "/bin/cat >/dev/null || exit 1\n"
                f"printf '%s' '{local_output}'\n"
            )
            adapter.chmod(0o700)
            policy(12, sha256(adapter.read_bytes()).hexdigest())
            external = "6"*32
            audio(external)
            command("consent", external, "--allow")
            external_job = json.loads(command("start", external, "--language", "en"))
            result = json.loads(command("run", external_job["id"], "--adapter", str(adapter)))
            assert json.loads(command("read", result["id"]))["segments"][0]["text"] == "Local adapter test."


            started = Path(temporary) / "pid"
            blocker = Path(temporary) / "blocker"
            blocker.write_text("#!/bin/sh\n" + f'echo "$$" > {shlex.quote(str(started))}\n' +
                               "/bin/sleep 25\n")
            blocker.chmod(0o700)
            policy(20, sha256(blocker.read_bytes()).hexdigest(), lease=30)
            interrupt_source = "9"*32
            audio(interrupt_source)
            command("consent", interrupt_source, "--allow")
            interrupted_job = json.loads(command("start", interrupt_source, "--language", "en"))
            isolated = {**env, "HOME":temporary, "XDG_STATE_HOME":temporary, "XDG_CONFIG_HOME":temporary}
            with subprocess.Popen([str(cli), "transcription", "run", interrupted_job["id"],
                    "--adapter", str(blocker)], cwd=temporary, env=isolated,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as invocation:
                until = time() + 8
                while not started.exists() and time() < until and invocation.poll() is None:
                    sleep(.02)
                assert started.exists(), "adapter did not start"
                adapter_pid = int(started.read_text())
                invocation.send_signal(signal.SIGINT)
                assert invocation.wait(timeout=5) != 0
                until = time() + 3
                while True:
                    try:
                        os.kill(adapter_pid, 0)
                    except ProcessLookupError:
                        break
                    assert time() < until, "interrupted CLI orphaned adapter"
                    sleep(.05)
                assert json.loads(command("status", interrupted_job["id"]))["state"] == "retry"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--workerd", action="store_true")
    parser.add_argument("--cli", type=Path)
    args = parser.parse_args()
    signer = build_signer()
    with TemporaryDirectory() as state:
        if args.workerd:
            with workerd_config() as config, worker(Path(state), config=config) as origin:
                exercise(origin, signer, args.cli)
        else:
            with TemporaryDirectory() as archive, native(
                Path(state), environment={"TIXOLOGY_LOCAL_CI_ARCHIVE_DIR": archive},
            ) as origin:
                exercise(origin, signer, args.cli)
            for path in Path(state).rglob("*"):
                if path.is_file():
                    assert TEXT.encode() not in path.read_bytes(), path
