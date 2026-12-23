# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1"]
# ///
"""Qualify reusable artifact references against isolated hosts."""
from base64 import b64encode
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory
from time import perf_counter
import sys
import subprocess
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from coincurve import PrivateKey
from run import ROOT, native, worker
from ticket_ci_receipts import OPERATOR, build_signer, signed


PROJECT = "/projects/artifacts"
MAX_ARTIFACT_ROUTE = PROJECT + "/artifacts/" + "4" * 32
MARKER = b"artifact plaintext regression fixture "
MAX_BYTES = (MARKER * (1048576 // len(MARKER) + 1))[:1048576]


def exercise(origin, signer):
    def send(method, path, data=None, **options):
        return signed(origin, signer, method, PROJECT + path, data, **options)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    link = "/artifacts/" + "1" * 32
    url = {"url": "https://example.invalid/report", "provenance": "fixture"}
    send("PUT", link, url, actor=2, expect=403)
    expected = send("PUT", link, url)
    assert expected["url"] == url["url"]
    assert expected["origin"] == origin + PROJECT
    assert expected["sha256"] is None
    assert expected == send("GET", link)
    assert expected == send("PUT", link, url)
    assert send("POST", link + "/link", {}) == {"iri": expected["iri"]}
    send("GET", link, actor=2, expect=404)
    send("POST", link + "/link", {}, actor=2, expect=403)
    for actor, action in [(2, "write"), (3, "read")]:
        send("POST", "/grants", {
            "id": "artifact-" + action, "parent_id": "root-task",
            "recipient": PrivateKey.from_int(actor).public_key_xonly.format().hex(),
            "branch": "/task/", "actions": [action], "delegable": False,
        }, expect=201)
    assert send("POST", link + "/link", {}, actor=2) == {"iri": expected["iri"]}
    send("GET", link, actor=2, expect=404)
    assert send("GET", link, actor=3) == expected
    send("POST", link + "/link", {}, actor=3, expect=403)

    retention = "/artifact-retention"
    report = retention + "/" + link.rsplit("/", 1)[-1]
    assert send("GET", retention) == {"finished_days":7,"unused_months":3}
    send("GET", report, actor=2, expect=404)
    before = send("GET", report, actor=3)
    assert before["kind"] == "external_url" and before["eligible_at"] is None
    assert "unverified_inventory" in before["blockers"]
    assert before["last_use_at"] == expected["created_at"]
    assert send("GET", report, actor=3) == before
    send("PUT", retention, {"finished_days":0,"unused_months":2}, expect=400)
    send("PUT", retention, {"finished_days":8,"unused_months":2}, actor=3, expect=403)
    assert send("PUT", retention, {"finished_days":8,"unused_months":2}) == {
        "finished_days":8,"unused_months":2,
    }
    assert send("GET", report)["policy"] == {"finished_days":8,"unused_months":2}
    send("PUT", report, {"finished_days":9,"unused_months":None,"pinned":True}, actor=3, expect=403)
    changed = send("PUT", report, {"finished_days":9,"unused_months":None,"pinned":True})
    assert changed["policy"] == {"finished_days":9,"unused_months":2}
    assert "pinned" in changed["blockers"]
    assert send("GET", report)["last_use_at"] == before["last_use_at"]
    touched = send("POST", report + "/use", {})
    assert touched["last_use_at"] >= before["last_use_at"]
    assert send("GET", report) == touched

    send("POST", "/nodes", {"id":"retention-ticket","path":"/task/fixture/","title":"Retention"}, expect=201)
    ticket = "/nodes/retention-ticket/artifact-links/report"
    send("PUT", ticket, {"source_project":"artifacts","artifact":link.rsplit("/",1)[-1],"relation":"cites"},
         expect=201)
    send("PUT", report, {"finished_days":365,"unused_months":1,"pinned":False})
    unfinished = send("GET", report)
    assert "unfinished_ticket" in unfinished["blockers"] and "source_hold" in unfinished["blockers"]
    resolve = "/tasks/retention-ticket/resolve"
    node = "/nodes/retention-ticket"
    resolution = {"expected_version":send("GET", node)["version"],"outcome":"obsolete",
                  "reason":"Fixture","evidence":["urn:fixture:retention"]}
    terminal = send("POST", resolve, resolution)["current"]
    completed = send("GET", report)
    assert "unfinished_ticket" not in completed["blockers"]
    assert completed["projected_deadline"] > unfinished["projected_deadline"]
    assert completed["eligible_at"] is None
    send("POST", resolve, {**resolution,"outcome":"reopened","expected_resolution":terminal["event_id"],
                           "expected_version":send("GET", node)["version"]})
    assert send("GET", report) == unfinished
    send("DELETE", ticket)
    assert send("GET", link) == expected

    start = perf_counter()
    for _ in range(30):
        assert send("GET", report)["eligible_at"] is None
    print(f"30 signed retention previews in {(perf_counter() - start)*1000:.0f} ms", flush=True)

    prefix = "https://example.invalid/"
    encoded_size = 2048 - len(prefix)
    boundary = prefix + "é" * (encoded_size // 6) + "a" * (encoded_size % 6)
    boundary_path = "/artifacts/" + "7" * 32
    stored = send("PUT", boundary_path, {"url": boundary, "provenance": "fixture"})
    assert len(stored["url"].encode()) == 2048
    assert send("GET", boundary_path) == stored

    for bad in (
        boundary + "a",

        "/report", "https://", "file:///tmp/report", "http://example.invalid",
        "https://user:password@example.invalid", "https:///user:password@example.invalid",
        "https://example.invalid?token=secret",
        "https://example.invalid/#secret", "https://localhost/report", "https://127.0.0.1",
        "https://[::1]", "https://169.254.169.254", "https://host.internal/report",
        "https://127.1", "https://example.invalid\\@127.0.0.1",
    ):
        send("PUT", "/artifacts/" + "2" * 32, {"url": bad, "provenance": "fixture"}, expect=400)
    send("GET", "/artifacts/" + "2" * 32, expect=404)

    send("PUT", "/artifacts/" + "5" * 32, {
        "data": b64encode(MAX_BYTES + b"X").decode(),
        "media_type": "application/octet-stream", "provenance": "fixture",
        "retention_policy": "fixture-retention",
    }, expect=413)

    for length, identifier in [(4096, "3"), (1048576, "4")]:
        data = MAX_BYTES[:length]
        upload = "/artifacts/" + identifier * 32
        payload = {"data": b64encode(data).decode(), "media_type": "application/octet-stream",
                   "provenance": "fixture", "retention_policy": "fixture-retention"}
        start = perf_counter()
        meta = send("PUT", upload, payload)
        write_ms = (perf_counter() - start) * 1000
        assert payload["data"] not in str(meta)
        assert meta["sha256"] == sha256(data).hexdigest()
        assert meta["size"] == length
        assert meta == send("GET", upload)
        start = perf_counter()
        assert send("GET", upload)["download"] == {"mode":"bytes"}
        contents = send("GET", upload + "/bytes")
        read_ms = (perf_counter() - start) * 1000
        assert contents["data"] == payload["data"]
        assert meta == send("PUT", upload, payload)
        send("PUT", upload, {**payload, "data": "eQ=="}, expect=409)
        send("GET", upload + "/bytes", actor=2, expect=404)
        print(f"{length} bytes: authenticated upload {write_ms:.1f} ms, read {read_ms:.1f} ms")

    collision = "/artifacts/" + "6" * 32
    barrier = Barrier(2)

    def submit(data):
        barrier.wait()
        return send("PUT", collision, {
            "data": data, "media_type": "application/octet-stream",
            "provenance": "fixture", "retention_policy": "fixture-retention",
        }, expect=(200, 409))

    with ThreadPoolExecutor(max_workers=2) as pool:
        candidates = ["YQ==", "Yg=="]
        replies = list(pool.map(submit, candidates))
    winners = [data for data, reply in zip(candidates, replies) if "iri" in reply]
    assert len(winners) == 1
    assert send("GET", collision + "/bytes")["data"] == winners[0]
    return meta


def different_origin(origin, signer, expected):
    assert origin + PROJECT != expected["origin"]
    signed(origin, signer, "POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expect=201)
    signed(origin, signer, "GET", MAX_ARTIFACT_ROUTE, expect=404)
    meta = signed(origin, signer, "PUT", MAX_ARTIFACT_ROUTE, {
        "data": "ZWxzZXdoZXJl", "media_type": "application/octet-stream",
        "provenance": "fixture", "retention_policy": "fixture-retention",
    })
    assert meta["origin"] == origin + PROJECT and meta["iri"] != expected["iri"]
    assert signed(origin, signer, "GET", MAX_ARTIFACT_ROUTE + "/bytes")["data"] == "ZWxzZXdoZXJl"


def restart_check(origin, signer, expected):
    assert signed(origin, signer, "GET", MAX_ARTIFACT_ROUTE) == expected
    data = signed(origin, signer, "GET", MAX_ARTIFACT_ROUTE + "/bytes")
    assert data["data"] == b64encode(MAX_BYTES).decode()



@contextmanager
def workerd_config(extra_vars=None, *, storage_probe=False):
    directory = ROOT / "crates/worker"
    command = ["worker-build", "--release", "--locked"]
    if storage_probe:
        command.extend(["--features", "storage-probe"])
    subprocess.run(command, cwd=directory, check=True)
    config = (directory / "wrangler.toml").read_text().replace(
        '[build]\ncommand = "worker-build --release --locked"\n', "",
    )
    config += '\n[[r2_buckets]]\nbinding = "TIXOLOGY_TICKET_ARCHIVE"\nbucket_name = "artifact-fixture"\n'
    config += '\n[vars]\nTIXOLOGY_ARCHIVE_ACTIVE_KEY_VERSION = "1"\n'
    config += f'TIXOLOGY_ARCHIVE_ENCRYPTION_KEY_1 = "{bytes([31] * 32).hex()}"\n'
    config += f'TIXOLOGY_ARCHIVE_NAMING_KEY_1 = "{bytes([51] * 32).hex()}"\n'
    for key, value in (extra_vars or {}).items():
        config += f'{key} = "{value}"\n'
    with NamedTemporaryFile(mode="w", suffix=".toml", dir=directory) as settings:
        settings.write(config)
        settings.flush()
        yield Path(settings.name)


if __name__ == "__main__":
    signer = build_signer()
    with TemporaryDirectory() as state:
        if sys.argv[1:] == ["--workerd"]:
            with workerd_config() as config:
                with worker(Path(state), config=config) as origin:
                    expected = exercise(origin, signer)
                with worker(Path(state), config=config) as origin:
                    restart_check(origin, signer, expected)
                with TemporaryDirectory() as other, worker(Path(other), config=config) as origin:
                    different_origin(origin, signer, expected)
        elif not sys.argv[1:]:
            with TemporaryDirectory() as archive:
                config = {"TIXOLOGY_LOCAL_CI_ARCHIVE_DIR": archive}
                with native(Path(state), environment=config) as origin:
                    expected = exercise(origin, signer)
                files = list(Path(archive).glob("ci-log-workspace-artifacts-*"))
                assert 3 <= len(files) <= 4
                for root in [Path(state), Path(archive)]:
                    for path in root.rglob("*"):
                        if path.is_file():
                            assert MARKER not in path.read_bytes(), path
                with native(Path(state), environment=config) as origin:
                    restart_check(origin, signer, expected)
                with TemporaryDirectory() as other, native(Path(other), environment=config) as origin:
                    different_origin(origin, signer, expected)
                largest = max(files, key=lambda path: path.stat().st_size)
                encrypted = largest.read_bytes()
                largest.write_bytes(encrypted[:-1] + bytes([encrypted[-1] ^ 1]))
                with native(Path(state), environment=config) as origin:
                    signed(origin, signer, "GET", MAX_ARTIFACT_ROUTE + "/bytes", expect=503)
                    signed(origin, signer, "GET", MAX_ARTIFACT_ROUTE + "/bytes", actor=2, expect=404)
                    assert signed(origin, signer, "GET", MAX_ARTIFACT_ROUTE) == expected
        else:
            raise SystemExit("expected --workerd or no arguments")
