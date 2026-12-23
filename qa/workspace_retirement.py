# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1"]
# ///
"""Drive signed source requests against an isolated, administratively staged lock."""
import argparse
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, nullcontext
from hashlib import sha256
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Barrier
from time import perf_counter, time

from run import native, worker
from workspace_artifacts import MAX_BYTES, OPERATOR, PROJECT, build_signer, signed, workerd_config
from workspace_uploads import raw

ROOT = "a" * 32
OPERATION = "b" * 32
URL = {"url": "https://example.invalid/retirement", "provenance": "fixture"}
DATA = b"retirement quota fixture"
MANIFEST = {
    "size": len(DATA), "sha256": sha256(DATA).hexdigest(), "media_type": "text/plain",
    "provenance": "fixture", "retention_policy": "fixture",
}
ARTIFACT = PROJECT + "/artifacts/" + ROOT
UPLOAD = PROJECT + "/artifact-uploads/" + ROOT
RETENTION = PROJECT + "/artifact-retention/" + ROOT
QUOTA = PROJECT + "/artifact-uploads/quota"
TICKET = PROJECT + "/nodes/linked"
OTHER = "d" * 32


def stage(state, action):
    # Both host processes are stopped. No production or HTTP mutation path exists.
    for path in state.rglob("*"):
        if not path.is_file():
            continue
        with path.open("rb") as source:
            if source.read(16) != b"SQLite format 3\x00":
                continue
        with closing(sqlite3.connect(path)) as db, db:
            if not db.execute("SELECT 1 FROM sqlite_schema WHERE name='workspace_uploads'").fetchone():
                continue
            if not db.execute("SELECT 1 FROM workspace_uploads WHERE id=?", (ROOT,)).fetchone():
                continue
            if action == "lock":
                db.execute("INSERT INTO workspace_retirements(operation,root,expires_at) VALUES (?,?,?)",
                           (OPERATION, ROOT, int(time()) + 120))
            else:
                assert action == "retire"
                db.execute("UPDATE workspace_retirements SET retired_at=? WHERE operation=?",
                           (int(time()), OPERATION))
                count = db.execute("SELECT count(*) FROM workspace_retirement_objects").fetchone()
                assert count == (1,), count
            return
    raise AssertionError("isolated project database not found")


def verify(origin, signer, status):
    send = lambda method, route, body=None, **kw: signed(origin, signer, method, route, body, **kw)
    assert not any(item["id"] == ROOT for item in send("GET", PROJECT + "/artifacts")["artifacts"])
    send("GET", ARTIFACT, expect=status)
    raw(origin, signer, "GET", ARTIFACT + "/chunks/0", status=status)
    send("GET", UPLOAD, expect=status)
    send("POST", UPLOAD, MANIFEST, expect=status)
    send("POST", UPLOAD + "/finalize", {}, expect=status)
    send("POST", RETENTION + "/use", {}, expect=status)
    send("POST", ARTIFACT + "/link", {}, expect=status)
    send("PUT", ARTIFACT, URL, expect=status)
    assert send("GET", QUOTA)["used_bytes"] == len(DATA)
    links = send("GET", TICKET + "/artifact-links")["links"]
    assert [item["link"]["id"] for item in links] == ["visible"], links


def verify_identical_uploads(origin, signer):
    route = PROJECT + "/artifacts/" + "e" * 32
    manifest = {**MANIFEST, "data": b64encode(MAX_BYTES).decode()}
    del manifest["size"], manifest["sha256"]
    barrier = Barrier(2)

    def submit(_):
        barrier.wait()
        return signed(origin, signer, "PUT", route, manifest)

    with ThreadPoolExecutor(max_workers=2) as workers:
        first, second = workers.map(submit, range(2))
    assert first == second == signed(origin, signer, "GET", route)
    assert first["size"] == len(MAX_BYTES)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workerd", action="store_true")
    args = parser.parse_args()
    signer = build_signer()
    with TemporaryDirectory() as location, TemporaryDirectory() as archive:
        state = Path(location)
        config = workerd_config() if args.workerd else nullcontext(None)
        with config as settings:
            def host():
                if args.workerd:
                    return worker(state, config=settings)
                return native(state, environment={"TIXOLOGY_LOCAL_CI_ARCHIVE_DIR": archive})

            with host() as origin:
                signed(origin, signer, "POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expect=201)
                signed(origin, signer, "POST", UPLOAD, MANIFEST)
                raw(origin, signer, "PUT", UPLOAD + "/chunks/0", DATA)
                signed(origin, signer, "POST", UPLOAD + "/finalize", {})
                signed(origin, signer, "POST", PROJECT + "/nodes",
                       {"id": "linked", "path": "/task/fixture/", "title": "Linked"}, expect=201)
                signed(origin, signer, "PUT", PROJECT + "/artifacts/" + OTHER, URL)
                for link, artifact in [("locked", ROOT), ("visible", OTHER)]:
                    signed(origin, signer, "PUT", TICKET + "/artifact-links/" + link,
                           {"source_project": "artifacts", "artifact": artifact, "relation": "cites"},
                           expect=201)
                assert len(signed(origin, signer, "GET", TICKET + "/artifact-links")["links"]) == 2
                verify_identical_uploads(origin, signer)
            start = perf_counter()
            stage(state, "lock")
            with host() as origin:
                verify(origin, signer, 409)
            stage(state, "retire")
            with host() as origin:
                verify(origin, signer, 404)
            print(f"one {len(DATA)}-byte committed chunk, two 11-request fence checks and restarts: {perf_counter() - start:.3f}s")


if __name__ == "__main__":
    main()
