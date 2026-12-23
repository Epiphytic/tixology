# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1"]
# ///
"""Signed asynchronous transcription checks with an offline WAV fixture."""
import json
import struct
import sys
from base64 import b64decode, b64encode
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter, sleep, time
from coincurve import PrivateKey

from run import native, worker
from workspace_artifacts import OPERATOR, build_signer, signed, workerd_config

PROJECT = "/projects/transcription"
SOURCE = "1" * 32
ENGINE = "a" * 64
TEXT = "Synthetic transcript from offline fixture."


def wave(seconds):
    payload = bytes([128]) * (8000 * seconds)
    return (b"RIFF" + struct.pack("<I", 36 + len(payload)) + b"WAVEfmt "
            + struct.pack("<IHHIIHH", 16, 1, 1, 8000, 8000, 1, 8)
            + b"data" + struct.pack("<I", len(payload)) + payload)


def exercise(origin, signer):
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
    assert send("POST", jobs, request)["id"] == job["id"]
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
    published = publish(claim2["generation"], good)
    assert published["transcript_of"] == {"source_id": SOURCE, "sha256": media["sha256"]}
    assert published["retention_policy"] == media["retention_policy"]
    content = send("GET", target + "/bytes")
    document = json.loads(b64decode(content["data"]))
    assert document["segments"] == good and document["engine_digest"] == ENGINE
    assert document["source"]["id"] == SOURCE and document["language"] == "en-US"
    send("POST", "/grants/other-transcriber/revoke")
    send("GET", target + "/bytes", actor=2, expect=404)
    send("PUT", consent_route, {"allow": False})
    send("GET", target + "/bytes", expect=404)
    assert b64decode(send("GET", src + "/bytes")["data"]) == wave(2)
    print(f"2-second WAV, {len(wave(2))} bytes, reservation through publication including lease expiry {(perf_counter()-begin)*1000:.1f} ms")


if __name__ == "__main__":
    signer = build_signer()
    with TemporaryDirectory() as state:
        if sys.argv[1:] == ["--workerd"]:
            with workerd_config() as config, worker(Path(state), config=config) as origin:
                exercise(origin, signer)
        else:
            with TemporaryDirectory() as archive, native(Path(state), environment={
                "TIXOLOGY_LOCAL_CI_ARCHIVE_DIR": archive,
            }) as origin:
                exercise(origin, signer)
