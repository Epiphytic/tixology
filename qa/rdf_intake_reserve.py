"""Exercise the lease-bound RDF index reserve on disposable project stores."""

import argparse
from contextlib import closing
from functools import partial
from pathlib import Path
import sqlite3
import subprocess
import os
from tempfile import TemporaryDirectory

from rdf_revision_index import OPERATOR, ROUTE, build_signer, manifest, project_db, signed_post
from run import native, worker

BACKFILL = "/imports/rdf-neighborhood/backfill"
TASK = "reserve"
SPEC = "/spec/repository/"
GRAPH = "<urn:a> <urn:p> <urn:b> .\n<urn:b> <urn:p> <urn:c> .\n"
QUERY = {"root": "urn:a", "predicates": ["urn:p"], "direction": "outgoing", "depth": 1}
INTAKE = f"/tasks/{TASK}/intake/linked"


def exercise(host, state, signer, axis):
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        post("/bootstrap", {"recipient": OPERATOR}, 201)
        post("/nodes", {"id": TASK, "path": "/task/reserve/", "title": TASK}, 201)
        post(f"/tasks/{TASK}/claim", {"lease_seconds": 300})
        other = f"{2:064x}"
        principal = subprocess.check_output(
            [signer, "pubkey"], text=True, env={"TIXOLOGY_SECRET_KEY": other},
        ).strip()
        for tree, branch, actions in (("task", "/task/reserve/", ["read", "claim"]),
                                      ("spec", SPEC, ["read"])):
            post("/grants", {"id": "other-" + tree, "parent_id": "root-" + tree, "branch": branch,
                             "recipient": principal, "actions": actions, "delegable": False}, 201)
    path = project_db(state)
    key = {"destination": SPEC, "source": "retained", "version": 1}
    claimed = {**key, "task": TASK}
    with closing(sqlite3.connect(path)) as db:
        for destination in (SPEC, "/spec/repository-other/"):
            db.execute("INSERT INTO import_graphs(destination,source,version,document) VALUES(?,?,1,?)",
                       (destination, key["source"], GRAPH))
        if axis == "rows":
            db.execute("INSERT INTO rdf_index_revisions(id,destination,source,assertions)"
                       " VALUES('quota','/history/','retained',262144)")
        elif axis == "bytes":
            db.execute("INSERT INTO rdf_index_revisions(id,destination,source,bytes)"
                       " VALUES('quota','/history/','retained',134217728)")
        else:
            db.execute("WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<4096)"
                       " INSERT INTO rdf_index_revisions(id,destination,source)"
                       " SELECT 'quota-'||i,'/history/','retained' FROM n")
        db.commit()
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        assert post(BACKFILL, key)["reason"] == "storage_quota"
        post(BACKFILL, claimed, 404, secret=other)
        post(BACKFILL, {**key, "destination": "/spec/repository-other/"}, 404, secret=other)
        assert post(BACKFILL, claimed) == {**key, "state": "ready"}
        post(BACKFILL, {**claimed, "version": 2}, 409)
        post(BACKFILL, {**claimed, "task": "missing"}, 404)
        assert post(BACKFILL, {**claimed, "destination": "/spec/repository-other/"})["reason"] == "storage_quota"
        full = post(INTAKE, QUERY)["neighborhood"]
        assert full["sha256"] and len(full["entities"]) == 2
        first = post(INTAKE, {**QUERY, "page_size": 1})["neighborhood"]
        assert first["cursor"] and first["sha256"] is None
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        last = post(INTAKE, {**QUERY, "page_size": 1, "cursor": first["cursor"]})["neighborhood"]
        assert first["entities"] + last["entities"] == full["entities"]
        assert last["sha256"] == full["sha256"]
        for mode in ("proposal", "import"):
            args = {"destination": SPEC, "source": mode, "manifest": manifest([GRAPH.encode()]),
                    "expected_version": 0}
            if mode == "proposal":
                args["mode"] = mode
            upload = post(ROUTE, args)["id"]
            part = f"{ROUTE}/{upload}/parts/0"
            if mode == "proposal":
                assert post(part, GRAPH.encode(), 429)["error"] == "RDF proposal requires index capacity"
            else:
                assert post(part, GRAPH.encode())["missing"] == []

    # Fill the remaining headroom with retained metadata. Collection may free
    # the space, but only once the retired reservation has actually been swept.
    second = {**claimed, "destination": "/spec/rules/"}
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT count(*) FROM rdf_stage_parts WHERE stage_id=?", (upload,)).fetchone() == (1,)
        db.execute("INSERT INTO import_graphs(destination,source,version,document) VALUES(?,?,1,?)",
                   (second["destination"], key["source"], GRAPH))
        if axis == "revisions":
            db.execute("WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<62)"
                       " INSERT INTO rdf_index_revisions(id,destination,source)"
                       " SELECT 'fill-'||i,'/history/','retained' FROM n")
        db.execute("INSERT INTO rdf_index_revisions(id,destination,source,bytes,assertions,retired)"
                   " SELECT 'release','/history/','retained',?,?,1",
                   ((64 << 20) - 8 * len(GRAPH) - 1024 if axis == "bytes" else 0,
                    32768 - 2 if axis == "rows" else 0))
        db.commit()
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        assert post(BACKFILL, second)["reason"] == "storage_quota"
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT count(*) FROM rdf_index_revisions WHERE destination='/spec/rules/'").fetchone() == (0,)
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        post("/imports", {"destination": "/spec/test/", "source": "trigger", "format": "turtle",
                          "policy": "trust_import", "content": GRAPH})
        assert post(BACKFILL, second)["state"] == "ready"
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT count(*) FROM rdf_index_revisions WHERE id='release'").fetchone() == (0,)
        db.execute("UPDATE task_leases SET expires_at=1")
        db.commit()
    with host(state) as origin:
        signed_post(origin, signer, BACKFILL, claimed, 404)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    args = parser.parse_args()
    host = (partial(native, executable=args.native.resolve() if args.native else None)
            if args.host == "native" else
            partial(worker, config=args.worker_config.resolve() if args.worker_config else None))
    signer = build_signer()
    for axis in ("rows", "bytes", "revisions"):
        with TemporaryDirectory() as tmp:
            exercise(host, Path(tmp) / "state", signer, axis)
        print(args.host, axis, "signed intake reserve passed", flush=True)
