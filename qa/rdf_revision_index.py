"""Run signed immutable RDF publication checks on a disposable host."""

import argparse
from contextlib import closing
from hashlib import sha256
from http.client import HTTPConnection
import json
import os
import sqlite3
from pathlib import Path
from statistics import median
import struct
import subprocess
import sys
import tempfile
from time import monotonic
from urllib.parse import urlsplit

from run import native, worker

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "crates/native/scripts"))
from signing import OPERATOR, SECRET, authorize, build_signer

ROUTE = "/imports/rdf-stage"
DESTINATION = "/spec/revision-index/"
PROJECT = "/projects/rdf-revision-index"


def manifest(parts, base=""):
    base_bytes = base.encode()
    return (b"TIXRDF11" + struct.pack(">I", len(base_bytes)) + base_bytes
            + struct.pack(">I", len(parts)) + b"".join(
        struct.pack(">II", len(part), part.count(b"\n")) + sha256(part).digest()
        for part in parts
    )).hex()


def pack(lines):
    parts = []
    batch = []
    length = 0
    for line in lines:
        if len(batch) == 256 or length + len(line) > 48 * 1024:
            parts.append(b"".join(batch))
            batch, length = [], 0
        batch.append(line)
        length += len(line)
    if batch:
        parts.append(b"".join(batch))
    return parts


def signed_post(origin, signer, route, payload, status=200, samples=None, *,
                secret=SECRET, discard_receipt=False, authorization=None, project=PROJECT, response_sizes=None):
    accepted_statuses = (status,) if isinstance(status, int) else status
    addr = urlsplit(origin)
    body = json.dumps(payload).encode() if isinstance(payload, dict) else payload
    headers = {
        "Authorization": authorization or authorize(signer, origin, "POST", project + route, body, secret),
        "Content-Type": "application/json" if isinstance(payload, dict) else "application/octet-stream",
    }
    conn = HTTPConnection(addr.hostname, addr.port, timeout=30)
    try:
        started = monotonic()
        conn.request("POST", project + route, body, headers)
        response = conn.getresponse()
        if discard_receipt:
            assert response.status in accepted_statuses
            return None
        result = response.read()
        if samples is not None:
            samples.append((monotonic() - started) * 1000)
        if response_sizes is not None:
            response_sizes.append(len(result))
        assert response.status in accepted_statuses, (route, response.status, result[:300])
        return result if route == "/exports/turtle" else json.loads(result)
    finally:
        conn.close()


def validate(post, commit_route, *, error=None, samples=None):
    advance = commit_route.removesuffix("/commit") + "/advance"
    for _ in range(1024):
        started = monotonic()
        reply = post(advance, {}, status=(200, error) if error else 200)
        if samples is not None:
            samples.append((monotonic() - started) * 1000)
        if error and "error" in reply:
            return reply
        if reply["validated"]:
            assert error is None, reply
            return reply
    raise AssertionError("staged RDF validation did not finish")


def validate_signed(origin, signer, commit_route):
    return validate(lambda route, payload, **kw: signed_post(origin, signer, route, payload, **kw),
                    commit_route)


def exercise(origin, signer):
    spans = {"part": [], "validation": [], "commit": []}

    def post(route, payload, status=200, metric=None):
        return signed_post(origin, signer, route, payload, status, spans.get(metric))

    def begin(source, version, parts, data=None):
        return post(ROUTE, {
            "destination": DESTINATION, "source": source, "expected_version": version,
            "manifest": data or manifest(parts), "policy": "trust_import",
        })["id"]

    def upload(source, version, parts, *, lose_receipt=False):
        upload_id = begin(source, version, parts)
        for number, part in reversed(list(enumerate(parts))):
            post(f"{ROUTE}/{upload_id}/parts/{number}", part, metric="part")
        if parts:
            post(f"{ROUTE}/{upload_id}/parts/0", parts[0])
        validate(post, f"{ROUTE}/{upload_id}/commit", samples=spans["validation"])
        if lose_receipt:
            signed_post(origin, signer, f"{ROUTE}/{upload_id}/commit", {}, discard_receipt=True)
        result = post(f"{ROUTE}/{upload_id}/commit", {}, metric="commit")
        assert post(f"{ROUTE}/{upload_id}/commit", {}) == result
        return result["version"]

    def read(source, version, part=0, status=200):
        return post(ROUTE + "/read", {
            "destination": DESTINATION, "source": source, "version": version, "part": part,
        }, status=status)

    post("/bootstrap", {"recipient": OPERATOR}, status=201)
    shared = b'_:b0 <urn:predicate> <urn:object> .\n'
    boundary = [shared * 256] * 32  # 8,192 wire assertions, one set assertion.
    assert upload("one", 0, boundary, lose_receipt=True) == 1
    assert upload("two", 0, [shared]) == 1
    assert upload("one", 1, [shared]) == 1  # Different transport, same graph.
    assert upload("one", 1, []) == 2
    assert read("one", 1, 31)["turtle"].encode() == boundary[31]
    assert read("one", 2, status=404)["error"]
    assert read("two", 1)["turtle"].encode() == shared
    oversized = begin("one", 2, boundary + [shared])
    post(f"{ROUTE}/{oversized}/commit", {}, status=413)
    post(f"{ROUTE}/{oversized}/abort", {})
    distinct = pack(
        f'<urn:subject:{i:05d}> <urn:payload> "{"x" * 209}" .\n'.encode()
        for i in range(8192)
    )
    uploads_before, commits_before = len(spans["part"]), len(spans["commit"])
    assert upload("distinct", 0, distinct) == 1
    assert read("distinct", 1, len(distinct) - 1)["turtle"].encode() == distinct[-1]
    profile = {
        "part": spans["part"][uploads_before:],
        "commit": spans["commit"][commits_before:],
    }
    abandoned = begin("reuse", 0, distinct[:1])
    post(f"{ROUTE}/{abandoned}/parts/0", distinct[0])
    post(f"{ROUTE}/{abandoned}/abort", {})
    restarted = begin("reuse", 0, distinct[:1])
    assert restarted != abandoned
    post(f"{ROUTE}/{restarted}/parts/0", distinct[0])
    validate(post, f"{ROUTE}/{restarted}/commit")
    assert post(f"{ROUTE}/{restarted}/commit", {})["version"] == 1
    assert read("distinct", 1)["turtle"].encode() == distinct[0]
    print(json.dumps({
        "boundary_statements": 8192, "boundary_bytes": sum(map(len, boundary)),
        "distinct_statements": 8192, "distinct_transport_bytes": sum(map(len, distinct)),
        "distinct_parts": len(distinct),
        "distinct_part_p50_ms": round(median(profile["part"]), 2),
        "distinct_part_p95_ms": round(sorted(profile["part"])[int(len(distinct) * 0.95)], 2),
        "distinct_commit_ms": round(profile["commit"][0], 2),
        "requests": {name: len(samples) for name, samples in spans.items()},
        "median_ms": {name: round(median(samples), 2) for name, samples in spans.items()},
        "max_ms": {name: round(max(samples), 2) for name, samples in spans.items()},
    }))


def check_upgrade(open_old, open_current, state, signer):
    binding = {"destination": DESTINATION, "source": "legacy"}
    graph = b"".join(
        f'_:old <urn:predicate> <urn:object:{i}> .\n'.encode() for i in range(300)
    )
    part = b'_:b0 <urn:staged> <urn:legacy> .\n'
    export = {**binding, "mode": "import"}
    with open_old(state) as origin:
        signed_post(origin, signer, "/bootstrap", {"recipient": OPERATOR}, 201)
        signed_post(origin, signer, "/imports", {
            **binding, "format": "turtle", "content": graph.decode(),
        })
        before = signed_post(origin, signer, "/exports/turtle", export)
        stage = signed_post(origin, signer, ROUTE, {
            **binding, "source": "old-stage", "expected_version": 0,
            "manifest": manifest([part]),
        })["id"]
        signed_post(origin, signer, f"{ROUTE}/{stage}/parts/0", part)
    db_path = project_db(state)
    with sqlite3.connect(db_path) as db:
        assert schema_version(db) == 44

    def advance(origin, operation):
        advance_id = signed_post(origin, signer, ROUTE, {
            **binding, "source": "scratch", "expected_version": 0,
            "manifest": manifest([]), "operation": operation,
        })["id"]
        signed_post(origin, signer, f"{ROUTE}/{advance_id}/abort", {})

    with open_current(state) as origin:
        assert signed_post(origin, signer, "/exports/turtle", export) == before
        validate_signed(origin, signer, f"{ROUTE}/{stage}/commit")
        assert signed_post(origin, signer, f"{ROUTE}/{stage}/commit", {})["version"] == 1
        assert signed_post(origin, signer, ROUTE + "/read", {
            **binding, "source": "old-stage", "version": 1, "part": 0,
        })["turtle"].encode() == part
        advance(origin, "first-legacy-batch")
        assert signed_post(origin, signer, "/exports/turtle", export) == before
    progress = (
        "SELECT ready,count(*) FROM rdf_index_revisions JOIN rdf_assertions ON revision=id "
        "WHERE source='legacy' GROUP BY ready"
    )
    with sqlite3.connect(db_path) as db:
        current_version = schema_version(db)
        assert current_version == latest_schema_version()
        assert db.execute(
            "SELECT 1 FROM sqlite_schema WHERE type='index' AND name='task_actions_command_history'"
        ).fetchone()
        assert db.execute(
            "SELECT 1 FROM pragma_table_info('rdf_stages') WHERE name='mode'"
        ).fetchone()
        assert db.execute(
            "SELECT 1 FROM pragma_table_info('rdf_index_revisions') WHERE name='stage_gc'"
        ).fetchone()
        assert db.execute("SELECT 1 FROM sqlite_schema WHERE name='task_detached_review'").fetchone()
        assert db.execute(progress).fetchone() == (0, 256)
    with open_current(state) as origin:
        started = monotonic()
        advance(origin, "second-legacy-batch")
        backfill_ms = (monotonic() - started) * 1000
        assert signed_post(origin, signer, "/exports/turtle", export) == before
    with sqlite3.connect(db_path) as db:
        assert db.execute(progress).fetchone() == (1, 300)
        assert db.execute("SELECT value FROM rdf_publication_sequence").fetchone() == (1,)
    with sqlite3.connect(db_path) as db:
        revision = db.execute(
            "SELECT id FROM rdf_index_revisions WHERE source='legacy' AND ready=1"
        ).fetchone()[0]
        before_parts = db.execute(
            "SELECT part,digest FROM rdf_index_parts WHERE revision=? ORDER BY part", (revision,),
        ).fetchall()
        db.execute("DELETE FROM rdf_assertions WHERE revision=?", (revision,))
        db.execute("UPDATE rdf_index_revisions SET ready=0 WHERE id=?", (revision,))
        db.execute(
            "INSERT INTO rdf_backfill_pending(destination,source,version) "
            "SELECT destination,source,version FROM rdf_index_revisions WHERE id=?", (revision,),
        )
    with open_current(state) as origin:
        advance(origin, "first-rebuild-batch")
        advance(origin, "second-rebuild-batch")
        assert signed_post(origin, signer, "/exports/turtle", export) == before
    with sqlite3.connect(db_path) as db:
        assert db.execute(progress).fetchone() == (1, 300)
        assert db.execute(
            "SELECT part,digest FROM rdf_index_parts WHERE revision=? ORDER BY part", (revision,),
        ).fetchall() == before_parts
    second_signer = f"{2:064x}"
    proposer = subprocess.check_output(
        [signer, "pubkey"], env={**os.environ, "TIXOLOGY_SECRET_KEY": second_signer}, text=True,
    ).strip()
    moving = {**binding, "source": "moving"}
    replacement = '<urn:new> <urn:predicate> <urn:object> .\n'
    with open_current(state) as origin:
        signed_post(origin, signer, "/grants", {
            "id": "suggest-legacy", "parent_id": "root-spec", "recipient": proposer,
            "branch": DESTINATION, "actions": ["read", "suggest"], "delegable": False,
        }, 201)
        signed_post(origin, signer, "/imports", {
            **moving, "format": "turtle", "content": graph.decode(),
        })
        proposal = signed_post(origin, signer, "/proposals", {
            "kind": "ontology_edit",
            "edits": [{**moving, "expected_version": 1, "content": replacement}],
        }, 201, secret=second_signer)
        signed_post(origin, signer, f'/proposals/{proposal["id"]}/approve', {})
        assert signed_post(origin, signer, "/exports/turtle", {
            **moving, "mode": "import",
        }) == replacement.encode()
    with sqlite3.connect(db_path) as db:
        assert db.execute(
            "SELECT version,ready,retired,assertions FROM rdf_index_revisions "
            "WHERE source='moving' ORDER BY retired"
        ).fetchall() == [(2, 1, 0, 1), (None, 0, 1, 256)]
        assert db.execute("SELECT count(*) FROM rdf_backfill_pending WHERE source='moving'").fetchone() == (0,)
    with sqlite3.connect(db_path) as db:
        db.execute(
            "INSERT INTO import_graphs(destination,source,document,version,staged) VALUES(?,'damaged','',1,1)",
            (DESTINATION,),
        )
        db.execute(
            "INSERT INTO rdf_publications(destination,source,version,bytes,parts,links,published_at) "
            "VALUES(?,'damaged',1,1,1,'[]',1)", (DESTINATION,),
        )
        db.execute(
            "INSERT INTO rdf_publication_parts(destination,source,version,part,turtle) "
            "VALUES(?,'damaged',1,0,CAST(X'FF' AS TEXT))", (DESTINATION,),
        )
    with open_current(state) as origin:
        assert signed_post(origin, signer, "/imports", {
            **binding, "source": "unrelated", "format": "turtle", "content": replacement,
        })["created"] == 1
    with sqlite3.connect(db_path) as db:
        assert db.execute(
            "SELECT failure FROM rdf_backfill_pending WHERE source='damaged'"
        ).fetchone() == ("RDF backfill source failed parity verification",)
    print(json.dumps({
        "upgrade": f"44 to {current_version}", "legacy_assertions": 300,
        "before_restart": 256, "after_restart": 300, "rebuilt_assertions": 300,
        "proposal_replaced_partial_version": 1, "damaged_part_preserved_unrelated_write": True,
        "second_backfill_begin_and_abort_ms": round(backfill_ms, 2),
    }))


def project_db(state):
    directory = Path(state)
    for path in sorted(set(directory.rglob("*.sqlite")) | set(directory.rglob("*.sqlite3"))):
        # The stopped workerd fixture can leave the database in WAL mode
        # without -wal or -shm files. Allow SQLite to open those files.
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=rw", uri=True)) as db:
            if db.execute("SELECT 1 FROM sqlite_schema WHERE name='import_graphs'").fetchone():
                return path
    raise AssertionError("RDF project SQLite database not found")


def latest_schema_version():
    migrations = Path(__file__).resolve().parents[1] / "migrations"
    return max(int(path.name.split("_", 1)[0]) for path in migrations.glob("[0-9][0-9][0-9][0-9]_*.sql"))


def schema_version(db):
    if db.execute("SELECT 1 FROM sqlite_schema WHERE name='tixology_schema'").fetchone():
        return db.execute("SELECT version FROM tixology_schema").fetchone()[0]
    return db.execute("PRAGMA user_version").fetchone()[0]


def check_full_head_history(open_current, state, signer):
    binding = {"destination": DESTINATION, "source": "retained"}
    original = b'<urn:old> <urn:predicate> <urn:object> .\n'
    replacement = b'<urn:new> <urn:predicate> <urn:object> .\n'
    inline = {**binding, "source": "inline"}
    legacy = b"".join(
        f'<urn:subject:{i}> <urn:predicate> <urn:object> .\n'.encode()
        for i in range(300)
    )
    inline_times, edit_times, stage_times = [], [], []

    def publish(origin, version, part):
        upload_id = signed_post(origin, signer, ROUTE, {
            **binding, "expected_version": version, "manifest": manifest([part]),
            "policy": "trust_import",
        })["id"]
        signed_post(origin, signer, f"{ROUTE}/{upload_id}/parts/0", part)
        route = f"{ROUTE}/{upload_id}/commit"
        validate_signed(origin, signer, route)
        receipt = signed_post(origin, signer, route, {}, samples=stage_times)
        assert receipt["version"] == version + 1
        assert signed_post(origin, signer, route, {}) == receipt

    def read(origin, version, part):
        assert signed_post(origin, signer, ROUTE + "/read", {
            **binding, "version": version, "part": 0,
        })["turtle"].encode() == part

    def export(origin, source):
        return signed_post(origin, signer, "/exports/turtle", {**source, "mode": "import"})

    with open_current(state) as origin:
        signed_post(origin, signer, "/bootstrap", {"recipient": OPERATOR}, 201)
    db_path = project_db(state)
    with sqlite3.connect(db_path) as db:
        # Each tombstone is the most recent change for a distinct binding.
        db.execute(
            "WITH RECURSIVE counter(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM counter WHERE n<16383) "
            "INSERT INTO rdf_source_head_history "
            "SELECT n,?,'removed-'||n,NULL FROM counter", (DESTINATION,),
        )
        db.execute("UPDATE rdf_publication_sequence SET value=16383")

    with open_current(state) as origin:
        publish(origin, 0, original)
        read(origin, 1, original)
        assert export(origin, binding) == original
    with sqlite3.connect(db_path) as db:
        assert db.execute("SELECT count(*) FROM rdf_source_head_history").fetchone() == (16384,)

    second_signer = f"{2:064x}"
    proposer = subprocess.check_output(
        [signer, "pubkey"], env={**os.environ, "TIXOLOGY_SECRET_KEY": second_signer}, text=True,
    ).strip()
    with open_current(state) as origin:
        assert signed_post(origin, signer, "/imports", {
            **inline, "format": "turtle", "content": legacy.decode(),
        }, samples=inline_times)["created"] == 1
        assert set(export(origin, inline).splitlines()) == set(legacy.splitlines())
        read(origin, 1, original)
    with sqlite3.connect(db_path) as db:
        assert db.execute(
            "SELECT version,next_part FROM rdf_backfill_pending WHERE source='inline'"
        ).fetchall() == [(1, 1)]

    with open_current(state) as origin:
        signed_post(origin, signer, "/grants", {
            "id": "suggest-inline", "parent_id": "root-spec", "recipient": proposer,
            "branch": DESTINATION, "actions": ["read", "suggest"], "delegable": False,
        }, 201)
        proposal = signed_post(origin, signer, "/proposals", {
            "kind": "ontology_edit",
            "edits": [{**inline, "expected_version": 1, "content": replacement.decode()}],
        }, 201, secret=second_signer)
        signed_post(origin, signer, f'/proposals/{proposal["id"]}/approve', {}, samples=edit_times)
        assert export(origin, inline) == replacement
        publish(origin, 1, replacement)
        read(origin, 1, original)
        read(origin, 2, replacement)
        assert export(origin, binding) == replacement

    with sqlite3.connect(db_path) as db:
        assert db.execute("SELECT count(*),max(sequence) FROM rdf_source_head_history").fetchone() == (
            16384, 16384,
        )
        assert db.execute("SELECT value FROM rdf_publication_sequence").fetchone() == (16387,)
        assert db.execute("SELECT source,version FROM import_graphs ORDER BY source").fetchall() == [
            ("inline", 2), ("retained", 2),
        ]
        assert db.execute(
            "SELECT version,ready FROM rdf_index_revisions WHERE source='inline' AND retired=0"
        ).fetchall() == [(2, 1)]
        assert db.execute(
            "SELECT count(*) FROM rdf_backfill_pending WHERE source='inline'"
        ).fetchone() == (0,)
        # Make one old row eligible for pruning. The next write can use its space.
        db.execute(
            "UPDATE rdf_source_head_history SET source='retained',version=0 WHERE sequence=1"
        )
    with open_current(state) as origin:
        assert signed_post(origin, signer, "/imports", {
            **inline, "format": "turtle", "content": original.decode(), "policy": "trust_import",
        })["updated"] == 1
        assert export(origin, inline) == original
        read(origin, 1, original)
        read(origin, 2, replacement)
    with sqlite3.connect(db_path) as db:
        assert db.execute("SELECT count(*) FROM rdf_source_head_history").fetchone() == (16384,)
        assert db.execute(
            "SELECT sequence,version FROM rdf_source_head_history WHERE source='inline'"
        ).fetchall() == [(16388, 3)]
    print(json.dumps({
        "head_history_rows": 16384, "publication_sequence": 16388,
        "history_resumed_at_sequence": 16388,
        "omitted_head_entries": 3, "retained_versions_read": [1, 2],
        "full_history_ms": {
            "inline": round(inline_times[0], 2),
            "edit": round(edit_times[0], 2),
            "stage_commit": round(stage_times[1], 2),
        },
    }))


def check_revision_cap(open_current, state, signer, legacy_only=False):
    first = b"".join(
        f'<urn:cap:{i:03d}> <urn:predicate> <urn:object> .\n'.encode()
        for i in range(256)
    )
    fallback = b'<urn:fallback> <urn:predicate> <urn:object> .\n'
    charge = 0 if legacy_only else 8 * len(first) + 512 * 256
    reserved_rows = 0 if legacy_only else 256
    parts = [fallback] if legacy_only else [first, fallback]
    source = "legacy-only" if legacy_only else "mixed"
    db_path = project_db(state)
    with sqlite3.connect(db_path) as db:
        totals = db.execute(
            "SELECT coalesce(sum(bytes),0),coalesce(sum(assertions),0) FROM rdf_index_revisions"
        ).fetchone()
        db.execute(
            "INSERT INTO rdf_index_revisions(id,destination,source,bytes,assertions) "
            "VALUES('quota-fixture',?,'quota-fixture',?,?)",
            (DESTINATION, 128 * 1024 * 1024 - charge - totals[0],
             256 * 1024 - reserved_rows - totals[1]),
        )

        if legacy_only:
            existing = db.execute("SELECT count(*) FROM rdf_index_revisions").fetchone()[0]
            db.execute(
                "WITH RECURSIVE counter(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM counter WHERE n<?) "
                "INSERT INTO rdf_index_revisions(id,destination,source) "
                "SELECT 'quota-metadata-'||n,?,'quota-fixture' FROM counter", (4096 - existing, DESTINATION),
            )
    with open_current(state) as origin:
        upload_id = signed_post(origin, signer, ROUTE, {
            "destination": DESTINATION, "source": source, "expected_version": 0,
            "manifest": manifest(parts),
        })["id"]
        for number, part in enumerate(parts):
            accepted = signed_post(origin, signer, f"{ROUTE}/{upload_id}/parts/{number}", part)
        assert accepted["missing"] == []
    with sqlite3.connect(db_path) as db:
        assert db.execute(
            "SELECT sum(bytes),sum(assertions) FROM rdf_index_revisions"
        ).fetchone() == (128 * 1024 * 1024, 256 * 1024)
        assert db.execute(
            "SELECT count(*) FROM rdf_assertions JOIN rdf_index_revisions ON revision=id "
            "WHERE source=?", (source,),
        ).fetchone() == (reserved_rows,)
        assert db.execute(
            "SELECT count(*) FROM rdf_stage_parts WHERE stage_id=?", (upload_id,),
        ).fetchone() == (1,)

    with open_current(state) as origin:
        replayed_part = signed_post(
            origin, signer, f"{ROUTE}/{upload_id}/parts/{len(parts)-1}", fallback,
        )
        assert replayed_part["missing"] == []
        validate_signed(origin, signer, f"{ROUTE}/{upload_id}/commit")
        signed_post(origin, signer, f"{ROUTE}/{upload_id}/commit", {}, discard_receipt=True)
        receipt = signed_post(origin, signer, f"{ROUTE}/{upload_id}/commit", {})
        assert receipt["version"] == 1
        for number, part in enumerate(parts):
            selected = signed_post(origin, signer, ROUTE + "/read", {
                "destination": DESTINATION, "source": source, "version": 1, "part": number,
            })
            assert selected["turtle"].encode() == part
    with sqlite3.connect(db_path) as db:
        assert db.execute(
            "SELECT count(*) FROM rdf_index_revisions WHERE source=? AND ready=1", (source,),
        ).fetchone() == (0,)
        if legacy_only:
            assert db.execute(
                "SELECT count(*) FROM rdf_index_revisions WHERE source=?", (source,),
            ).fetchone() == (0,)
    print(json.dumps({
        "reservation_mode": source, "bytes": 128 * 1024 * 1024, "assertions": 256 * 1024,
        "indexed_rows": reserved_rows, "fallback_parts": 1, "published_parts": len(parts),
    }))


def check_index(state):
    with sqlite3.connect(project_db(state)) as db:
        found = db.execute(
            "SELECT assertions,bytes,parts FROM rdf_index_revisions WHERE source='distinct'"
        ).fetchone()
        rows, charge, parts = found
        assert rows == 8192
        actual = db.execute(
            "SELECT count(*) FROM rdf_assertions WHERE revision=(SELECT id FROM "
            "rdf_index_revisions WHERE source='distinct')"
        ).fetchone()[0]
        assert actual == rows
        assert db.execute("SELECT count(*) FROM rdf_publication_parts").fetchone() == (0,)
        assert db.execute("SELECT value FROM rdf_publication_sequence").fetchone() == (5,)
        assert db.execute(
            "SELECT count(DISTINCT revision) FROM rdf_assertions JOIN rdf_index_revisions ON revision=id "
            "WHERE source='reuse' AND version=1 AND ready=1"
        ).fetchone() == (1,)
        size = db.execute("PRAGMA page_count").fetchone()[0] * db.execute(
            "PRAGMA page_size"
        ).fetchone()[0]
        print(json.dumps({
            "distinct_rows": actual, "distinct_reservation_bytes": charge,
            "distinct_sql_parts": parts, "project_sqlite_page_bytes": size,
        }))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--previous-native", type=Path)
    parser.add_argument("--previous-worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    parser.add_argument("--legacy-only-cap", action="store_true")
    parser.add_argument("--full-head-history", action="store_true")
    args = parser.parse_args()
    signer = args.signer or build_signer()
    def open_current(state):
        return (native(state, executable=args.native) if args.host == "native"
                else worker(state, config=args.worker_config))

    previous = args.previous_native if args.host == "native" else args.previous_worker_config
    with tempfile.TemporaryDirectory(prefix="tix-rdf-revision-index-") as state:
        if args.full_head_history:
            check_full_head_history(open_current, state, signer)
        elif previous:
            def open_previous(path):
                return (native(path, executable=previous) if args.host == "native"
                        else worker(path, config=previous))

            check_upgrade(open_previous, open_current, state, signer)
        else:
            state = Path(state)
            profile_state = state / "profile"
            with open_current(profile_state) as origin:
                exercise(origin, signer)
            check_index(profile_state)
            # Keep the exact quota fixture independent of retired revisions
            # that the host can collect after the profile ends.
            quota_state = state / "quota"
            with open_current(quota_state) as origin:
                signed_post(origin, signer, "/bootstrap", {"recipient": OPERATOR}, 201)
            check_revision_cap(open_current, quota_state, signer, legacy_only=args.legacy_only_cap)
