"""Qualify memory eligibility on disposable native and workerd projects."""

import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import statistics
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter, time

from rdf_revision_index import project_db
from run import native, suite_worker
from signing import OPERATOR, authorize
from slot2_exact_claim import BUILDER
from workflow_rework_profile import signed

PROJECT = "/projects/au33-eligibility"
ENDPOINT = "/memory-eligibility"
FILE = "src/fixture.rs"
SECRET = "synthetic evidence excluded from eligibility"


def exercise(host, directory, signer):
    def call(method, path, *args, **kwargs):
        return signed(origin, signer, method, PROJECT + path, *args, **kwargs)

    def proof(path, body, session, principal=OPERATOR):
        data = json.dumps([principal, body], sort_keys=True, separators=(",", ":")).encode()
        return body | {"origin_proof": authorize(
            signer, "https://memory-session.tixology.invalid", "POST", PROJECT + path,
            data, f"{session:064x}")}

    def eligible(body, actor=1, outcome=200):
        principal = OPERATOR if actor == 1 else BUILDER
        return call("POST", ENDPOINT, proof(ENDPOINT, body, 21, principal), actor=actor, expect=outcome)

    def create(id, scope, *, origin_session=22, **fields):
        path = "/memory/" + id
        draft = {"body": SECRET, "confidence": "observation", "scope": scope,
                 "criticality": "critical"} | fields
        return call("POST", path, proof(path, draft, origin_session), expect=201)

    def ids(report):
        assert report["format"] == "memory-delivery-eligibility-v1"
        assert SECRET not in json.dumps(report)
        return [row["id"] for row in report["candidates"]]

    with host(directory) as origin:
        call("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
        for id in ("visible", "hidden"):
            call("POST", "/nodes", {"id": id, "path": f"/task/{id}/", "title": id}, expect=201)
        call("POST", "/grants", {"id": "visible-reader", "parent_id": "root-task",
                                "recipient": BUILDER, "branch": "/task/visible/",
                                "actions": ["read"]}, expect=201)
        file_scope = {"files": [FILE]}
        visible = file_scope | {"tickets": ["visible"]}
        hidden = file_scope | {"tickets": ["hidden"]}
        create("file-memory", file_scope)
        create("visible-memory", visible)
        create("hidden-memory", hidden)
        create("wrong-file", {"tickets": ["visible"], "files": ["src/unrelated.rs"]})
        timing_scope = {"tickets": ["visible"], "files": ["src/timing.rs"]}
        create("decay", timing_scope, criticality="high")
        create("explicit", timing_scope, criticality="low", new_for=600)
        create("override", timing_scope)
        def timing():
            return {row["id"]: row["reason"] for row in eligible({
                "scope": timing_scope, "policy": {"threshold": 80, "brand_new_seconds": 0},
            }, actor=2)["candidates"]}
        assert timing() == {"decay": "score_threshold", "explicit": "explicit_new", "override": "critical"}
        create("self", visible, origin_session=21, new_for=3600)
        create("self-editor", visible, new_for=3600)
        path = "/memory/self-editor/confirm"
        call("POST", path, proof(path, {"expected_sequence": 0, "evidence": ["edit-proof"]}, 21))
        proposed = "/memory/suggested/suggest"
        call("POST", proposed, proof(proposed, {
            "body": SECRET, "scope": visible, "confidence": "observation", "criticality": "critical",
        }, 22), expect=201)
        call("POST", "/memory/unattributed", {"body": SECRET, "scope": visible,
             "confidence": "observation", "criticality": "critical"}, expect=201)
        request = {"scope": visible}
        assert ids(eligible(request, actor=2)) == ["visible-memory"]
        assert set(ids(eligible(request))) == {"file-memory", "visible-memory"}
        assert ids(eligible({"scope": file_scope})) == ["file-memory"]
        assert ids(eligible({"scope": visible, "ids": [
            "visible-memory", "visible-memory", "hidden-memory", "self", "self-editor"
        ]}, actor=2)) == ["visible-memory"]
        eligible({"scope": hidden}, actor=2, outcome=404)
        eligible({"scope": file_scope}, actor=2, outcome=404)
        eligible({"scope": {"files": ["../secret"]}}, outcome=400)
        eligible({"scope": visible, "policy": {"threshold": 0}}, outcome=400)
        eligible({"scope": visible, "page_size": 257}, outcome=400)
        eligible({"scope": visible, "ids": ["visible-memory"], "page_size": 1}, outcome=400)
        limited = eligible({"scope": visible, "page_size": 1})
        assert ids(limited) == ["file-memory"] and limited["next_cursor"] == "file-memory"
        limited = eligible({"scope": visible, "page_size": 1, "after": limited["next_cursor"]})
        assert ids(limited) == ["visible-memory"] and limited["next_cursor"] is None
        call("POST", ENDPOINT, request, expect=400)
        call("POST", ENDPOINT, proof(ENDPOINT, request, 21), actor=2, expect=400)
        assert SECRET in call("GET", "/memory/self-editor", actor=2)["body"]

        samples = []
        for _ in range(12):
            start = perf_counter()
            assert ids(eligible(request, actor=2)) == ["visible-memory"]
            samples.append((perf_counter() - start) * 1000)
        print(json.dumps({"workload": "representative", "requests": len(samples),
                          "median_signed_ms": round(statistics.median(samples), 2)}))

    with closing(sqlite3.connect(project_db(directory))) as db, db:
        db.execute("UPDATE knowledge_memory SET published_at = ?, meaningful_at = ? "
                   "WHERE id IN ('decay', 'explicit', 'override')", (int(time()) - 86400,) * 2)
        db.execute("UPDATE knowledge_memory SET new_until = ? WHERE id = 'explicit'", (int(time()),))
    with host(directory) as origin:
        assert timing() == {"override": "critical"}
        selected = call("GET", "/memory/override", actor=2)
        assert selected["body"] == SECRET
        call("POST", "/grants/visible-reader/revoke")
        call("GET", "/memory/override", actor=2, expect=404)
        eligible({"scope": timing_scope, "ids": [selected["id"]]}, actor=2, outcome=404)
        print(json.dumps({"workload": "lifecycle", "decay": True, "new_expiry": True,
                          "critical_override": True, "revocation": True}))

    public = subprocess.check_output(
        [signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": f"{22:064x}"}, text=True,
    ).strip()
    scope = json.dumps({"project": PROJECT.rsplit("/", 1)[-1], "files": ["src/paged.rs"]})
    initial = int(time()) - 10
    with closing(sqlite3.connect(project_db(directory))) as db, db:
        db.executemany(
            """INSERT INTO knowledge_memory
               (id, scope, body, confidence, evidence, lifetime, author, event_id, created_at, expires_at,
                disposition, criticality, published_at, meaningful_revision, meaningful_at, origin_session, revision_session)
               VALUES (?, ?, ?, 'observation', '[]', '{"kind":"ttl","seconds":3600}', 'fixture', ?, ?, ?,
                       'published', ?, ?, 1, ?, ?, ?)""",
            ((f"paged-{i:03}", scope, SECRET, f"page-event-{i:03}", initial, initial + 3600,
              "critical" if i == 256 else "low", initial, initial, public, public)
             for i in range(257)),
        )
    request = {"scope": {"files": ["src/paged.rs"]}, "page_size": 256,
               "policy": {"threshold": 100, "brand_new_seconds": 0}}
    with host(directory) as origin:
        samples = []
        for _ in range(12):
            start = perf_counter()
            first = eligible(request)
            assert ids(first) == [] and first["next_cursor"] == "paged-255", first
            samples.append((perf_counter() - start) * 1000)
        print(json.dumps({"workload": "bounded_page", "examined": 257,
                          "requests": len(samples), "median_signed_ms": round(statistics.median(samples), 2)}))
    with closing(sqlite3.connect(project_db(directory))) as db, db:
        db.execute("UPDATE knowledge_memory SET expires_at = ? WHERE id = 'paged-000'", (int(time()),))
    with host(directory) as origin:
        tail = eligible(request | {"after": first["next_cursor"]})
        assert ids(tail) == ["paged-256"] and tail["next_cursor"] is None, tail


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    host = parser.add_mutually_exclusive_group(required=True)
    host.add_argument("--native", type=Path)
    host.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path, required=True)
    args = parser.parse_args()
    worker = suite_worker()
    with TemporaryDirectory(prefix="memory-eligibility-") as directory:
        if args.native:
            exercise(lambda state: native(state, executable=args.native), Path(directory), args.signer)
        else:
            exercise(lambda state: worker(state, config=args.worker_config), Path(directory), args.signer)


if __name__ == "__main__":
    main()
