"""Qualify the archive projection on the local Durable Object schema."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from statistics import median
from time import perf_counter, sleep
from pathlib import Path
import subprocess
from tempfile import NamedTemporaryFile, TemporaryDirectory

from run import ROOT, worker
from signing import OPERATOR, build_signer
from workflow_rework_profile import signed


def qualify_hydration(origin, signer):
    def fixture(name, mode):
        project = "/projects/" + name
        def call(method, route, body=None, **kwargs):
            return signed(origin, signer, method, project + route, body, **kwargs)
        call("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
        call("PUT", "/archive/policy", {"scope": "/task/", "inactivity_seconds": 1})
        original = call("POST", "/_archive-projection-probe", {"mode": mode})["original"]
        exact = {
            "operation_id": "restore-projection-example",
            "node_version": 3,
            "original_digest": hashlib.sha256(original.encode()).hexdigest(),
        }
        return call, json.loads(original), exact

    detail = "/nodes/projection-example"
    foreground = detail + "?access=foreground"
    restore = "/archive/restore/projection-example"
    call, original, exact = fixture("archive-hydration", "keep")
    call("POST", restore, exact, actor=2, expect=403)
    call("POST", restore, {**exact, "node_version": 2}, expect=409)
    call("POST", restore, {**exact, "original_digest": "0" * 64}, expect=409)
    assert call("GET", foreground, actor=2, expect=404)["error"] == "node not found"
    assert call("GET", "/archive/preview")["exclusions"]["unknown_access"] == 1
    assert call("GET", detail + "?duplicates=1", expect=503)["error"] == "ticket archive unavailable"

    times = []
    for _ in range(3):
        start = perf_counter()
        body = call("GET", detail)
        times.append((perf_counter() - start) * 1000)
        assert body["document"] == original
        assert body["version"] == 3
    assert call("GET", "/archive/preview")["exclusions"]["unknown_access"] == 1
    assert call("GET", foreground)["document"] == original
    assert call("GET", "/archive/preview")["exclusions"]["within_threshold"] == 1

    # The loopback fixture delays completion after R2. A restore runs under
    # project order during the open window, changing the pointer.
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = pool.submit(call, "GET", foreground, expect=409)
        deadline = perf_counter() + 2
        while not call("GET", "/_archive-fixture-pending"):
            assert perf_counter() < deadline, "read never reached post-R2 revalidation window"
            sleep(0.02)
        receipt = call("POST", restore, exact)
        assert pending.result()["error"] == "archive document state changed"
    assert call("GET", foreground)["document"] == original

    assert receipt == {
        **exact, "restored": True, "task_id": "projection-example",
        "restored_at": receipt["restored_at"],
    }
    assert call("POST", restore, exact) == receipt
    call("POST", restore, {**exact, "node_version": 2}, expect=409)
    call("POST", restore, {**exact, "operation_id": "another-restore"}, expect=409)

    for mode in ("corrupt", "unkeyed"):
        call, _, unavailable_exact = fixture("archive-" + mode, mode)
        assert call("POST", restore, unavailable_exact, expect=503)["error"] == "ticket archive unavailable"
        assert call("GET", foreground, actor=2, expect=404)["error"] == "node not found"
        assert call("GET", foreground, expect=503)["error"] == "ticket archive unavailable"
        assert call("GET", "/archive/preview")["exclusions"]["unknown_access"] == 1

    _, _, unbound_exact = fixture("archive-missing-binding", "keep")
    original_json = json.dumps(original, ensure_ascii=False, separators=(",", ":"))
    print({
        "restored_document_bytes": len(original_json.encode()),
        "ordinary_reads": len(times),
        "ordinary_read_median_ms": round(median(times), 1),
    })
    return exact, receipt, unbound_exact


def exercise(signer):
    directory = ROOT / "crates/worker"
    subprocess.run(
        ["worker-build", "--release", "--locked", "--out-dir", "build/archive-projection",
         "--features", "storage-probe"],
        cwd=directory, check=True,
    )
    config = (directory / "wrangler.toml").read_text().replace(
        '[build]\ncommand = "worker-build --release --locked"\n', "",
    ).replace('main = "build/worker/shim.mjs"', 'main = "build/archive-projection/worker/shim.mjs"')
    config += '\n[[r2_buckets]]\nbinding = "ARCHIVE_PROJECTION_FIXTURE"\nbucket_name = "archive-projection-fixture"\n'
    archive_binding = '\n[[r2_buckets]]\nbinding = "TIXOLOGY_TICKET_ARCHIVE"\nbucket_name = "archive-hydration-fixture"\n'
    config += archive_binding
    config += '\n[vars]\nTIXOLOGY_ARCHIVE_FIXTURE_DELAY = "1"\n'
    config += f'TIXOLOGY_ARCHIVE_ENCRYPTION_KEY_1 = "{bytes([31] * 32).hex()}"\n'
    config += f'TIXOLOGY_ARCHIVE_NAMING_KEY_1 = "{bytes([51] * 32).hex()}"\n'
    with NamedTemporaryFile(mode="w", suffix=".toml", dir=directory) as settings:
        settings.write(config)
        settings.flush()
        with TemporaryDirectory(prefix="tix-archive-projection-") as state:
            with worker(state, config=Path(settings.name)) as origin:
                project = "/projects/archive-projection"
                signed(origin, signer, "POST", project + "/bootstrap", {"recipient": OPERATOR}, expect=201)
                result = signed(origin, signer, "POST", project + "/_archive-projection-probe", {})
                assert result["original_bytes"] > 6000, result
                assert 0 < result["hot_bytes"] < result["original_bytes"] // 4, result
                print(result)
                exact, receipt, unbound_exact = qualify_hydration(origin, signer)
            settings.seek(0)
            settings.truncate()
            settings.write(config.replace(archive_binding, ""))
            settings.flush()
            with worker(state, config=Path(settings.name)) as origin:
                project = "/projects/archive-missing-binding"
                restore = "/archive/restore/projection-example"
                assert signed(origin, signer, "POST", project + restore, unbound_exact, expect=503)["error"] == "ticket archive unavailable"
                assert signed(origin, signer, "POST", "/projects/archive-hydration" + restore, exact) == receipt
                detail = project + "/nodes/projection-example?access=foreground"
                assert signed(origin, signer, "GET", detail, expect=503)["error"] == "ticket archive unavailable"
                assert signed(origin, signer, "GET", detail, actor=2, expect=404)["error"] == "node not found"
                preview = signed(origin, signer, "GET", project + "/archive/preview")
                assert preview["exclusions"]["unknown_access"] == 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--signer", type=Path)
    exercise(parser.parse_args().signer or build_signer())
