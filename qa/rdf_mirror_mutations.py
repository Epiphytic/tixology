"""Verify signed mixed RDF captures across restart on a disposable host."""
import argparse
from contextlib import closing
from functools import partial
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic

from rdf_mirror_capture import (
    GRAPH, MIRROR, OPERATOR, PUBLISHER_SECRET, SCOPE, STAGE, binding, build_signer,
    content, manifest, mirror_authority, native, pending, project_db, signed_post, worker, write,
)
from rdf_revision_index import validate


def setup(post, publisher, enabled):
    post("/bootstrap", {"recipient": OPERATOR}, 201)
    post("/grants", {"id": "publisher", "parent_id": "root-spec", "recipient": publisher,
                     "branch": SCOPE, "actions": ["read", "suggest"], "delegable": False}, 201)
    write(post, "baseline")
    if enabled:
        mirror_authority(post, publisher, True)
        post(MIRROR + "/bind", binding(publisher), secret=PUBLISHER_SECRET)


def stage(send, source, proposal):
    data = content(source).encode()
    request = {**GRAPH, "source": source, "expected_version": 0, "manifest": manifest([data])}
    if proposal:
        request["mode"] = "proposal"
    path = STAGE + "/" + send(STAGE, request)["id"]
    send(path + "/parts/0", data)
    validate(send, path + "/commit")
    return send(path + "/commit", {})


def verify(events):
    expected = [
        ("baseline", "sample", 1),
        ("upsert", "sample", 2),
        ("upsert", "direct", 1),
        ("upsert", "reviewed", 1),
        ("upsert", "edit", 1),
        ("upsert", "local", 1),
        ("upsert", "local", 2),
        ("delete", "sample", 3),
    ]
    for sequence, (operation, source, version) in enumerate(expected):
        want = sequence, operation, source, version
        event = events[sequence] if sequence < len(events) else None
        actual = None
        if event:
            snapshot, = event["snapshots"]
            assert snapshot["destination"] == GRAPH["destination"]
            assert not snapshot.get("withdrawn")
            actual = event["sequence"], event["operation"], snapshot["source"], snapshot["version"]
        assert actual == want, (want, actual)
    assert len(events) == len(expected)
    assert len({e["event_id"] for e in events}) == len(events)


LOCAL = {**GRAPH, "source": "local"}


def patch(author, version, add="", retract=""):
    change = {**LOCAL, "kind": "ontology_patch", "expected_version": version,
              "add": add, "retract": retract}
    return "/proposals/" + author("/proposals", change, 201)["id"] + "/approve"


def approve(post, route):
    receipt = post(route, {})
    assert receipt["outcome"] == "approved"
    assert post(route, {}) == receipt


def snapshots(state):
    with closing(sqlite3.connect(project_db(state))) as db:
        return db.execute("""
            SELECT source,version,inline_turtle,staged_version
            FROM rdf_mirror_snapshots ORDER BY sequence
        """).fetchall()


def exercise(host, state, signer, publisher, enabled):
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        author = partial(post, secret=PUBLISHER_SECRET)
        setup(post, publisher, enabled)
        write(post, "second")
        write(post, "second")
        stage(post, "direct", False)
        pid = stage(author, "reviewed", True)["result"]["proposal"]
        approve(post, f"/proposals/{pid}/approve")
        edit = {**GRAPH, "source": "edit", "expected_version": 0, "content": content("edit")}
        pid = author("/proposals", {"kind": "ontology_edit", "edits": [edit]}, 201)["id"]
        approve(post, f"/proposals/{pid}/approve")
        rejected = patch(author, 0, content("rejected"))
        assert post(rejected.removesuffix("approve") + "reject", {})["outcome"] == "rejected"
        stale = patch(author, 0, content("stale"))
        decision = patch(author, 0, content("addition"))
        if enabled:
            before = pending(post)["events"]

    if enabled:
        original = snapshots(state)
        with closing(sqlite3.connect(project_db(state))) as db, db:
            db.execute("""CREATE TRIGGER fail_capture BEFORE INSERT ON rdf_mirror_events
                          BEGIN SELECT RAISE(ABORT,'fixture failure'); END""")
        with host(state) as origin:
            post = partial(signed_post, origin, signer)
            post(decision, {}, 500)
            assert pending(post)["events"] == before
            assert post(STAGE + "/version", LOCAL)["version"] == 0
        assert snapshots(state) == original
        with closing(sqlite3.connect(project_db(state))) as db, db:
            assert db.execute("SELECT count(*) FROM rdf_local_sources").fetchone() == (0,)
            assert db.execute("SELECT outcome FROM proposals WHERE id=?",
                              (decision.split("/")[2],)).fetchone() == ("pending",)
            db.execute("DROP TRIGGER fail_capture")

    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        author = partial(post, secret=PUBLISHER_SECRET)
        approve(post, decision)
        assert post(stale, {})["outcome"] == "stale"
        approve(post, patch(author, 1, retract=content("addition")))
        assert post(MIRROR + "/delete", {**GRAPH, "expected_version": 2})["version"] == 3
        if enabled:
            events = pending(post)["events"]
            verify(events)

    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        if enabled:
            assert pending(post)["events"] == events
        for source in ("direct", "reviewed"):
            part = post(STAGE + "/read", {**GRAPH, "source": source, "version": 1, "part": 0})
            assert part["turtle"] == content(source)
        assert post(STAGE + "/version", LOCAL)["version"] == 2
        assert post("/exports/turtle", {**LOCAL, "mode": "import"}) == b""

    if enabled:
        assert snapshots(state) == [
            ("sample", 1, content("baseline"), None),
            ("sample", 2, content("second"), None),
            ("direct", 1, None, 1),
            ("reviewed", 1, None, 1),
            ("edit", 1, content("edit"), None),
            ("local", 1, content("addition"), None),
            ("local", 2, "", None),
            ("sample", 3, None, None),
        ], snapshots(state)
        return events
    else:
        assert not snapshots(state)
        with closing(sqlite3.connect(project_db(state))) as db:
            assert db.execute("SELECT count(*) FROM rdf_mirror_events").fetchone() == (0,)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--native", type=lambda p: Path(p).resolve())
    parser.add_argument("--worker-config", type=lambda p: Path(p).resolve())
    args = parser.parse_args()
    host = (partial(native, executable=args.native) if args.host == "native"
            else partial(worker, config=args.worker_config))
    signer = build_signer()
    publisher = subprocess.check_output(
        [signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": PUBLISHER_SECRET}, text=True,
    ).strip()
    with TemporaryDirectory() as folder:
        for enabled in (False, True):
            started = monotonic()
            exercise(host, Path(folder) / str(enabled), signer, publisher, enabled)
            elapsed = monotonic() - started
            print(f"{args.host} mirror={enabled} verified in {elapsed:.2f}s", flush=True)
