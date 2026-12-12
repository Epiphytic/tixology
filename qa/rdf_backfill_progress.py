"""Signed exact backfill must stop when a step leaves its cursor unchanged."""

import argparse
from contextlib import closing
from functools import partial
from hashlib import sha256
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from rdf_revision_index import DESTINATION, OPERATOR, build_signer, project_db, signed_post
from run import native, worker


def exercise(host, state, signer):
    route = "/imports/rdf-neighborhood/backfill"
    binding = {"destination": DESTINATION, "source": "legacy", "version": 1}
    export = {"destination": DESTINATION, "source": "legacy", "mode": "import"}
    graph = "".join(f"<urn:s{i:02}> <urn:p> <urn:o> .\n" for i in range(65))
    with host(state) as origin:
        signed_post(origin, signer, "/bootstrap", {"recipient": OPERATOR}, 201)
    path = project_db(state)
    with closing(sqlite3.connect(path)) as db:
        for source in ("legacy", "failed", "mixed", "degree", "transport", "pages"):
            db.execute("INSERT INTO import_graphs(destination,source,version,document) VALUES(?,?,1,?)",
                       (DESTINATION, source, graph))
        db.execute("UPDATE rdf_backfill_pending SET failure='private diagnostic' WHERE source='failed'")
        # Existing transport already reserves its storage, even at capacity.
        digest = sha256(graph.encode()).hexdigest()
        db.execute("INSERT INTO rdf_part_content(digest,turtle) VALUES(?,?)", (digest, graph))
        db.execute("INSERT INTO rdf_index_revisions(id,destination,source,version,transport_ready,parts,bytes,assertions) "
                   "VALUES('transport',?,'transport',1,1,1,?,65)", (DESTINATION, len(graph)*8 + 65*512))
        db.execute("INSERT INTO rdf_index_parts(revision,part,digest) VALUES('transport',0,?)", (digest,))
        db.execute("INSERT INTO rdf_index_revisions(id,destination,source,assertions) VALUES('quota',?,'quota',262079)",
                   (DESTINATION,))
        for name in ("mixed", "degree", "pages"):
            db.execute("INSERT INTO rdf_index_revisions(id,destination,source,version,transport_ready,ready,adjacency_blocked) "
                       "VALUES(?,?,?,1,1,1,?)", (name, DESTINATION, name, int(name == "degree")))
        db.executemany("INSERT INTO rdf_assertions(revision,subject,predicate,object) VALUES('mixed',?,'urn:p',?)",
                       [("<urn:a>", "<urn:o>"), ("<urn:b>", "<urn:tixology:node:other:private>")])
        db.executemany("INSERT INTO rdf_assertions(revision,subject,predicate,object) "
                       "VALUES('pages',?,'urn:p','<urn:o>')", [(f"<urn:s{i:02}>",) for i in range(65)])
        db.commit()
        plan = db.execute("EXPLAIN QUERY PLAN SELECT 1 FROM rdf_assertions WHERE revision='pages' "
                          "AND subject='<urn:s00>' AND predicate='urn:p' AND object='<urn:o>' "
                          "AND neighborhood_partition IS NULL").fetchall()
        print("pending key plan", plan, flush=True)
    errors = []

    def expect(source, status, **extra):
        query = {**binding, "source": source}
        actual = post(route, query)
        expected = {**query, "state": status, **extra}
        if actual != expected:
            errors.append((expected, actual))

    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        post(route, {**binding, "version": 2}, 409)
        assert post("/exports/turtle", export) == graph.encode()
        for _ in range(2):
            expect("legacy", "unavailable", reason="storage_quota")
            expect("failed", "unavailable", reason="source_failed")
            expect("mixed", "unavailable", reason="no_progress")
        expect("degree", "unavailable")
        expect("transport", "ready")
        assert post("/exports/turtle", {**export, "source": "transport"}) == graph.encode()
        for status in ("pending", "pending", "ready"):
            expect("pages", status)
    with closing(sqlite3.connect(path)) as db:
        if db.execute("SELECT 1 FROM rdf_index_revisions WHERE source='legacy'").fetchone():
            errors.append("blocked backfill created an index revision")
        assert db.execute("SELECT count(*) FROM rdf_assertions WHERE revision='mixed' "
                          "AND neighborhood_partition IS NULL").fetchone() == (2,)
        assert db.execute("SELECT failure FROM rdf_backfill_pending WHERE source='failed'").fetchone() == (
            "private diagnostic",)
        assert db.execute("SELECT assertions FROM rdf_index_revisions WHERE id='transport'").fetchone() == (65,)
        assert db.execute("SELECT count(*) FROM rdf_assertions WHERE revision='transport'").fetchone() == (65,)
        db.execute("DELETE FROM rdf_index_revisions WHERE id='quota'")
        db.commit()
    assert not errors, errors
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        expect("legacy", "ready")
        assert post("/exports/turtle", export) == graph.encode()
    assert not errors, errors


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    args = parser.parse_args()
    host = (partial(native, executable=args.native.resolve() if args.native else None)
            if args.host == "native" else
            partial(worker, config=args.worker_config.resolve() if args.worker_config else None))
    with TemporaryDirectory() as tmp:
        exercise(host, Path(tmp) / "state", build_signer())
    print(args.host, "signed RDF backfill progress passed")
