# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1"]
# ///
"""Qualify signed raw artifact chunks on disposable SQLite and workerd."""
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from hashlib import sha256
from tempfile import TemporaryDirectory
from pathlib import Path
from time import monotonic, perf_counter, sleep, time
from urllib.parse import urlsplit
import http.client
import sys
from coincurve import PrivateKey

from run import native, worker
from workspace_artifacts import OPERATOR, PROJECT, build_signer, signed, workerd_config
import json
from signing import authorize

CHUNK = 1024 * 1024
MARKER = b"streaming archive plaintext fixture "
DATA = (MARKER * (CHUNK // len(MARKER) + 1))[:CHUNK]
TAIL = b"tail"
ABANDONED = b"expiry fixture archive chunk"
CHECKPOINT = b"resume after host restart"
ID = "8" * 32
SIGNING_SECRET = bytes.fromhex("68c5ad431f762dc0479feb8a974da516d420b6d9d47b92532776b7c20db6e097")
FILE_LIMIT = CHUNK + len(TAIL)
LIMITS = {
    "TIXOLOGY_ARTIFACT_MAX_UPLOAD_BYTES": str(FILE_LIMIT),
    "TIXOLOGY_ARTIFACT_UPLOAD_QUOTA_BYTES": str(2 * FILE_LIMIT),
    "TIXOLOGY_ARTIFACT_UPLOAD_TTL_SECONDS": "12",
}



def raw(origin, signer, method, route, body=None, *, actor=1, status=200, unknown=False, length=None):
    headers = {"Authorization": authorize(signer, origin, method, route, body, f"{actor:064x}")}
    if body is not None:
        headers["Content-Type"] = "application/octet-stream"
    dest = urlsplit(origin)
    with closing(http.client.HTTPConnection(dest.hostname, dest.port, timeout=15)) as conn:
        transfer = [body[:137], body[137:]] if unknown else body
        if length is None:
            conn.request(method, route, transfer, headers, encode_chunked=unknown)
        else:
            conn.putrequest(method, route)
            for key, value in headers.items():
                conn.putheader(key, value)
            conn.putheader("Content-Length", str(length))
            conn.endheaders()
        response = conn.getresponse()
        result = response.read()
        expected = status if isinstance(status, tuple) else (status,)
        assert response.status in expected, (method, route, response.status, result[:180])
        if method == "GET" and response.status == 200:
            assert response.getheader("content-type") == "application/octet-stream"
        return result


def exercise(origin, signer, *, early_length=False):
    upload = PROJECT + "/artifact-uploads/" + ID
    chunks = upload + "/chunks/"
    artifact = PROJECT + "/artifacts/" + ID
    plan = {
        "size": len(DATA) + len(TAIL), "sha256": sha256(DATA + TAIL).hexdigest(),
        "media_type": "application/octet-stream", "provenance": "fixture",
        "retention_policy": "fixture",
    }
    signed(origin, signer, "POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expect=201)
    signed(origin, signer, "POST", PROJECT + "/nodes", {
        "id": "upload-check", "path": "/task/upload-check/", "title": "Upload storage boundary",
    }, expect=201)
    signed(origin, signer, "POST", upload, plan, actor=2, expect=403)
    signed(origin, signer, "POST", upload, {**plan, "size": FILE_LIMIT + 1}, expect=413)
    created = signed(origin, signer, "POST", upload, plan)
    assert signed(origin, signer, "POST", upload, plan) == created
    signed(origin, signer, "GET", artifact, expect=404)
    quota = PROJECT + "/artifact-uploads/quota"
    assert signed(origin, signer, "GET", quota)["reserved_bytes"] == FILE_LIMIT
    barrier = Barrier(2)

    def reserve(identifier):
        barrier.wait()
        return signed(origin, signer, "POST", PROJECT + "/artifact-uploads/" + identifier, plan,
                      expect=(200, 429))

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(reserve, ["7" * 32, "6" * 32]))
    winners = [reply["id"] for reply in results if "id" in reply]
    assert len(winners) == 1, results
    assert signed(origin, signer, "GET", quota)["reserved_bytes"] == 2 * FILE_LIMIT
    signed(origin, signer, "DELETE", PROJECT + "/artifact-uploads/" + winners[0])
    signed(origin, signer, "POST", upload + "/finalize", {}, expect=409)
    raw(origin, signer, "PUT", chunks + "1", TAIL, status=409)
    if early_length:
        raw(origin, signer, "PUT", chunks + "0", b"", status=413, length=CHUNK + 1)
    else:
        raw(origin, signer, "PUT", chunks + "0", DATA + b"x", status=413)
    raw(origin, signer, "PUT", chunks + "0", DATA + b"x", unknown=True, status=413)
    raw(origin, signer, "PUT", chunks + "0", b"x", status=400)
    raw(origin, signer, "PUT", chunks + "0", DATA, actor=2, status=403)
    start = perf_counter()
    raw(origin, signer, "PUT", chunks + "0", DATA, unknown=True)
    write_ms = (perf_counter() - start) * 1000
    raw(origin, signer, "PUT", chunks + "0", DATA)
    resumed = signed(origin, signer, "GET", upload)
    assert resumed["next_position"] == 1
    assert {key: resumed[key] for key in plan} == plan
    raw(origin, signer, "PUT", chunks + "0", b"z" * CHUNK, status=409)
    raw(origin, signer, "PUT", chunks + "1", TAIL)
    start = perf_counter()
    meta = signed(origin, signer, "POST", upload + "/finalize", {})
    finalize_ms = (perf_counter() - start) * 1000
    assert meta["sha256"] == plan["sha256"] and meta["size"] == plan["size"]
    catalog = signed(origin, signer, "GET", PROJECT + "/artifacts")
    assert any(item["id"] == ID and item["sha256"] == plan["sha256"] for item in catalog["artifacts"])
    link = PROJECT + "/nodes/upload-check/artifact-links/streamed"
    intent = {"source_project": PROJECT.rsplit("/", 1)[1], "artifact": ID, "relation": "cites"}
    signed(origin, signer, "PUT", link, intent, expect=201)
    assert signed(origin, signer, "GET", link)["artifact"] == meta
    signed(origin, signer, "DELETE", link)
    signed(origin, signer, "GET", link, expect=404)
    assert signed(origin, signer, "GET", artifact) == meta
    assert meta["download"] == {"mode":"chunks"}
    assert signed(origin, signer, "POST", upload + "/finalize", {}) == meta
    raw(origin, signer, "GET", artifact + "/chunks/0", actor=2, status=404)
    start = perf_counter()
    assert raw(origin, signer, "GET", artifact + "/chunks/0") == DATA
    read_ms = (perf_counter() - start) * 1000
    assert raw(origin, signer, "GET", artifact + "/chunks/1") == TAIL
    assert signed(origin, signer, "GET", quota)["used_bytes"] == FILE_LIMIT
    wait_for_reserved(origin, signer, quota, 0)
    assert signed(origin, signer, "POST", artifact + "/link", {}) == {"iri": meta["iri"]}
    assert signed(origin, signer, "GET", PROJECT + "/nodes/upload-check")["title"] == "Upload storage boundary"

    marker = ABANDONED
    short = {**plan, "size": len(marker), "sha256": sha256(marker).hexdigest()}
    wrong = PROJECT + "/artifact-uploads/" + "5" * 32
    signed(origin, signer, "POST", wrong, {**short, "sha256": "0" * 64})
    barrier = Barrier(2)

    def submit(chunk):
        barrier.wait()
        return raw(origin, signer, "PUT", wrong + "/chunks/0", chunk, status=(200, 409))

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(submit, [marker, b"z" * len(marker)]))
    assert sum(b"next_position" in reply for reply in results) == 1, results
    signed(origin, signer, "POST", wrong + "/finalize", {}, expect=409)
    signed(origin, signer, "DELETE", wrong)

    grant = {"id": "fixture-upload", "parent_id": "root-task",
             "recipient": PrivateKey(SIGNING_SECRET).public_key_xonly.format().hex(),
             "branch": "/task/", "actions": ["read", "write"], "delegable": False}
    signed(origin, signer, "POST", PROJECT + "/grants", grant, expect=201)
    signer_actor = int.from_bytes(SIGNING_SECRET, "big")
    expiry = PROJECT + "/artifact-uploads/" + "4" * 32
    signed(origin, signer, "POST", expiry, short, actor=signer_actor)
    raw(origin, signer, "PUT", expiry + "/chunks/0", marker, actor=signer_actor)
    owner_expiry = PROJECT + "/artifact-uploads/" + "3" * 32
    started = signed(origin, signer, "POST", owner_expiry, short)
    raw(origin, signer, "PUT", owner_expiry + "/chunks/0", marker)
    assert raw(origin, signer, "GET", artifact + "/chunks/1", actor=signer_actor) == TAIL
    signed(origin, signer, "POST", PROJECT + "/grants/fixture-upload/revoke")
    raw(origin, signer, "GET", artifact + "/chunks/1", actor=signer_actor, status=404)
    signed(origin, signer, "POST", expiry + "/finalize", {}, actor=signer_actor, expect=403)
    sleep(max(0, started["expires_at"] + 2 - time()))
    wait_for_reserved(origin, signer, quota, 0)
    raw(origin, signer, "PUT", expiry + "/chunks/0", marker, status=404)
    raw(origin, signer, "PUT", owner_expiry + "/chunks/0", marker, status=409)
    signed(origin, signer, "POST", owner_expiry + "/finalize", {}, expect=409)
    assert signed(origin, signer, "GET", owner_expiry)["state"] == "retired"
    checkpoint = PROJECT + "/artifact-uploads/" + "2" * 32
    signed(origin, signer, "POST", checkpoint, {
        **plan, "size": len(CHECKPOINT), "sha256": sha256(CHECKPOINT).hexdigest(),
    })
    raw(origin, signer, "PUT", checkpoint + "/chunks/0", CHECKPOINT)
    print(f"{plan['size']} bytes: first chunk {write_ms:.1f} ms, finalize {finalize_ms:.1f} ms, first read {read_ms:.1f} ms")


def wait_for_reserved(origin, signer, quota, expected):
    until = monotonic() + 10
    while True:
        reserved = signed(origin, signer, "GET", quota)["reserved_bytes"]
        if reserved == expected:
            return
        assert monotonic() < until, (reserved, expected)
        sleep(0.1)


def corrupt_storage(*roots):
    envelope_size = CHUNK + 41
    candidates = []
    for root in roots:
        for path in Path(root).rglob("*"):
            if path.is_file():
                data = path.read_bytes()
                assert MARKER not in data and SIGNING_SECRET not in data
                assert SIGNING_SECRET.hex().encode() not in data
                if len(data) == envelope_size:
                    candidates.append(path)
                assert len(data) != len(ABANDONED) + 41, ("retired object still stored", path)
    assert len(candidates) == 1, candidates
    path = candidates[0]
    envelope = path.read_bytes()
    path.write_bytes(envelope[:-1] + bytes([envelope[-1] ^ 1]))


def check_corruption(origin, signer):
    artifact = PROJECT + "/artifacts/" + ID
    raw(origin, signer, "GET", artifact + "/chunks/0", status=503)
    assert raw(origin, signer, "GET", artifact + "/chunks/1") == TAIL
    assert signed(origin, signer, "GET", artifact)["size"] == FILE_LIMIT
    checkpoint = PROJECT + "/artifact-uploads/" + "2" * 32
    assert signed(origin, signer, "GET", checkpoint)["next_position"] == 1
    signed(origin, signer, "POST", checkpoint + "/finalize", {})
    assert raw(origin, signer, "GET", PROJECT + "/artifacts/" + "2" * 32 + "/chunks/0") == CHECKPOINT


if __name__ == "__main__":
    signer = build_signer()
    with TemporaryDirectory() as state:
        if sys.argv[1:] in (["--workerd"], ["--workerd-fence"]):
            with workerd_config(LIMITS, storage_probe=True) as config:
                with worker(Path(state), config=config) as origin:
                    if sys.argv[1:] == ["--workerd"]:
                        exercise(origin, signer)
                    else:
                        signed(origin, signer, "POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expect=201)
                    route = PROJECT + "/_upload-marker-probe"
                    proof = authorize(signer,origin,"POST",route,b"{}",f"{1:064x}")

                    def replay_probe(reopened):
                        # Keep the origin and signed event exact across the
                        # restart, while connecting to its new ephemeral port.
                        address = urlsplit(reopened)
                        with closing(http.client.HTTPConnection(address.hostname,address.port,timeout=15)) as connection:
                            connection.request("POST",route,b"{}",{
                                "Host":urlsplit(origin).netloc,
                                "Authorization":proof,
                                "Content-Type":"application/json",
                            })
                            reply = connection.getresponse()
                            content = json.loads(reply.read())
                            assert reply.status == 200,(reply.status,content)
                            return content

                    started = perf_counter()
                    observed = replay_probe(origin)
                    assert observed == {
                        "late_put_denied": True, "marker_denied": True,
                        "single_untouched_by_upload_fence": True,
                        "single_late_put_denied": True, "single_marker_denied": True,
                    },observed
                    print(f"exact raw and upload fence probe: {perf_counter() - started:.3f}s")
                if sys.argv[1:] == ["--workerd"]:
                    corrupt_storage(state)
                with worker(Path(state), config=config, advertised_origin=origin) as reopened:
                    assert replay_probe(reopened) == {"reopened_raw_denied":True,"reopened_upload_denied":True}
                if sys.argv[1:] == ["--workerd"]:
                    with worker(Path(state),config=config) as reopened:
                        check_corruption(reopened,signer)
        elif not sys.argv[1:]:
            with TemporaryDirectory() as archive:
                environment = {**LIMITS, "TIXOLOGY_LOCAL_CI_ARCHIVE_DIR": archive}
                with native(Path(state), environment=environment) as origin:
                    exercise(origin, signer, early_length=True)
                corrupt_storage(state, archive)
                with native(Path(state), environment=environment) as origin:
                    check_corruption(origin, signer)
        else:
            raise SystemExit("expected --workerd, --workerd-fence or no arguments")
