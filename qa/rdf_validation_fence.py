"""Check staged RDF validation and publication on a disposable local host."""

import argparse
import os
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from rdf_revision_index import (
    DESTINATION, OPERATOR, PROJECT, ROUTE, authorize, build_signer, manifest, pack,
    project_db, schema_version, signed_post, validate,
)
from run import native, worker


CHILD = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"


def exercise(open_host, state, signer):
    parts = pack([f'<urn:node:{i}> <urn:predicate> <urn:object> .\n'.encode()
                  for i in range(257)])

    with open_host(state) as origin:
        def post(route, payload, status=200):
            return signed_post(origin, signer, route, payload, status)

        post("/bootstrap", {"recipient": OPERATOR}, 201)
        upload = post(ROUTE, {
            "destination": DESTINATION, "source": "fenced", "expected_version": 0,
            "manifest": manifest(parts),
        })["id"]
        for number, part in enumerate(parts):
            post(f"{ROUTE}/{upload}/parts/{number}", part)
        post(f"{ROUTE}/{upload}/commit", {}, 409)
        first = post(f"{ROUTE}/{upload}/advance", {})
        assert first["validated"] is False
        assert post(f"{ROUTE}/version", {"source": "fenced", "destination": DESTINATION})["version"] == 0

    with open_host(state) as origin:
        for _ in range(8):
            if post(f"{ROUTE}/{upload}/advance", {})["validated"]:
                break
        else:
            raise AssertionError("validation did not complete after restart")
        post("/nodes", {"id": "ref", "path": "/task/ref/", "title": "Reference"}, 201)
        stale = post(f"{ROUTE}/{upload}/commit", {}, 409)
        assert "validation required" in stale["conflicts"][0]["reason"]
        for _ in range(8):
            if post(f"{ROUTE}/{upload}/advance", {})["validated"]:
                break
        else:
            raise AssertionError("validation did not complete after a generation change")
        route = f"{ROUTE}/{upload}/commit"
        authorization = authorize(signer, origin, "POST", PROJECT + route, b"{}")
        signed_post(origin, signer, route, {}, discard_receipt=True, authorization=authorization)
        receipt = signed_post(origin, signer, route, {}, authorization=authorization)
        assert receipt["version"] == 1
        assert post(route, {}) == receipt
        retract_hidden_reference(origin, signer)

    with sqlite3.connect(project_db(state)) as db:
        audit = db.execute(
            "SELECT actor,event_id,publication_sequence FROM rdf_publications WHERE source='fenced'"
        ).fetchall()
        assert len(audit) == 1 and audit[0][0] == OPERATOR and len(audit[0][1]) == 64
        assert audit[0][2] == 1


def retract_hidden_reference(origin, signer):
    def post(route, payload, status=200):
        return signed_post(origin, signer, route, payload, status, secret=f"{2:064x}")

    def stage(source, version, parts):
        upload = post(ROUTE, {
            "destination": DESTINATION, "source": source, "expected_version": version,
            "manifest": manifest(parts), "policy": "trust_import",
        })["id"]
        for number, part in enumerate(parts):
            post(f"{ROUTE}/{upload}/parts/{number}", part)
        return upload

    for grant, parent, branch, actions in (
        ("publish", "root-spec", DESTINATION, ["read", "write"]),
        ("reference", "root-task", "/task/ref/", ["read"]),
    ):
        signed_post(origin, signer, "/grants", {
            "recipient": CHILD, "id": grant, "parent_id": parent, "branch": branch, "actions": actions,
        }, 201)

    ref = b"<urn:tixology:node:rdf-revision-index:ref>"
    statements = {
        "predicate": b"<urn:s> " + ref + b" <urn:o> .\n",
        "object": b"<urn:s> <urn:p> " + ref + b" .\n",
        "datatype": b'<urn:s> <urn:p> "typed"^^' + ref + b" .\n",
    }
    retractions = {}
    for position, statement in statements.items():
        initial = stage(position, 0, [statement])
        commit = f"{ROUTE}/{initial}/commit"
        validate(post, commit)
        post(commit, {})
        retraction = stage(position, 1, [])
        retractions[position] = f"{ROUTE}/{retraction}/commit"
    for commit in retractions.values():
        validate(post, commit)
    signed_post(origin, signer, "/grants/reference/revoke", {})
    for position, commit in retractions.items():
        post(commit, {}, 409)
        denied = validate(post, commit, error=404)
        assert denied["error"] == "node not found"
        binding = {"source": position, "destination": DESTINATION}
        assert post(f"{ROUTE}/version", binding)["version"] == 1
        part = {**binding, "version": 1, "part": 0}
        assert post(f"{ROUTE}/read", part)["turtle"] == ""
        assert signed_post(origin, signer, f"{ROUTE}/read", part)["turtle"].encode() == statements[position]

    subject = b"<urn:tixology:node:rdf-revision-index:spec-ref> <urn:p> <urn:o> .\n"
    signed_post(origin, signer, "/nodes", {
        "id": "spec-ref", "path": f"{DESTINATION}ref/", "title": "Local subject",
    }, 201)
    initial = stage("subject", 0, [subject])
    commit = f"{ROUTE}/{initial}/commit"
    validate(post, commit)
    post(commit, {})
    retraction = stage("subject", 1, [])
    commit = f"{ROUTE}/{retraction}/commit"
    validate(post, commit)
    assert post(commit, {})["version"] == 2


def deployment_read(open_host, state, signer):
    cold = f"{11:064x}"
    cold_root = subprocess.check_output(
        [signer, "pubkey"], env={**os.environ, "TIXOLOGY_SECRET_KEY": cold}, text=True,
    ).strip()
    binding = {"destination": DESTINATION, "source": "deployment-read"}
    part = b"<urn:s> <urn:p> <urn:o> .\n"
    with open_host(state, cold_root=cold_root) as origin:
        def post(route, value, **options):
            return signed_post(origin, signer, route, value, **options)

        post("/epochs", {"id": "rdf-working", "recipient": OPERATOR},
             status=201, project="/v1/deployment", secret=cold)
        post("/grants", {"id": "rdf-reader", "parent_id": "rdf-working", "recipient": CHILD},
             status=201, project="/v1/deployment")
        post("/bootstrap", {"recipient": OPERATOR}, status=201)
        stage = post(ROUTE, {**binding, "expected_version": 0, "manifest": manifest([part])})["id"]
        post(f"{ROUTE}/{stage}/parts/0", part)
        commit = f"{ROUTE}/{stage}/commit"
        validate(post, commit)
        assert post(commit, {})["version"] == 1
        selector = {**binding, "version": 1, "part": 0}
        assert post(f"{ROUTE}/read", selector, secret=f"{2:064x}")["turtle"].encode() == part
        post(f"/keys/{CHILD}/revoke", {}, project="/v1/deployment", secret=cold)
        post(f"{ROUTE}/read", selector, secret=f"{2:064x}", status=(403, 404))
        assert post(f"{ROUTE}/read", selector)["turtle"].encode() == part


def upgrade(previous_host, current_host, previous_schema, state, signer):
    binding = {"destination": DESTINATION, "source": "upgrade"}
    part = b'<urn:existing> <urn:p> <urn:o> .\n'
    new_part = b'<urn:replacement> <urn:p> <urn:o> .\n'
    with previous_host(state) as origin:
        signed_post(origin, signer, "/bootstrap", {"recipient": OPERATOR}, 201)
        signed_post(origin, signer, "/imports", {
            **binding, "format": "turtle", "content": part.decode(),
        })
        upload = signed_post(origin, signer, ROUTE, {
            **binding, "expected_version": 1, "manifest": manifest([new_part]),
            "policy": "trust_import",
        })["id"]
        signed_post(origin, signer, f"{ROUTE}/{upload}/parts/0", new_part)
    with sqlite3.connect(project_db(state)) as db:
        assert schema_version(db) == previous_schema

    with current_host(state) as origin:
        def post(route, payload, **kw):
            return signed_post(origin, signer, route, payload, **kw)

        old = post("/exports/turtle", {**binding, "mode": "import"})
        assert old == part
        commit = f"{ROUTE}/{upload}/commit"
        post(commit, {}, status=409)
        validate(post, commit)
        assert post("/exports/turtle", {**binding, "mode": "import"}) == old
        receipt = post(commit, {})
        assert receipt["version"] == 2
        assert post(f"{ROUTE}/read", {**binding, "version": 2, "part": 0})["turtle"].encode() == new_part
    with sqlite3.connect(project_db(state)) as db:
        current_schema = schema_version(db)
        assert current_schema >= 55
    print(f"schema {previous_schema} -> {current_schema}, preserved prior head and open upload")


def legacy_commit_rows(previous_host, current_host, state, signer, count, quota_full):
    parts = pack([f'<urn:legacy:{i}> <urn:p> <urn:o> .\n'.encode()
                  for i in range(count * 256)])
    assert len(parts) == count
    binding = {"destination": DESTINATION, "source": "legacy-upload"}
    previous_binding = {**binding, "source": "previously-committed"}
    previous_part = b"<urn:existing> <urn:p> <urn:o> .\n"
    with previous_host(state) as origin:
        signed_post(origin, signer, "/bootstrap", {"recipient": OPERATOR}, 201)
        old_upload = signed_post(origin, signer, ROUTE, {
            **previous_binding, "expected_version": 0, "manifest": manifest([previous_part]),
        })["id"]
        signed_post(origin, signer, f"{ROUTE}/{old_upload}/parts/0", previous_part)
        old_commit = f"{ROUTE}/{old_upload}/commit"
        old_receipt = signed_post(origin, signer, old_commit, {})
        upload = signed_post(origin, signer, ROUTE, {
            **binding, "expected_version": 0, "manifest": manifest(parts),
        })["id"]
        for number, part in enumerate(parts):
            signed_post(origin, signer, f"{ROUTE}/{upload}/parts/{number}", part)
    database = project_db(state)
    with closing(sqlite3.connect(database)) as db:
        assert schema_version(db) == 44
        assert db.execute("SELECT count(*) FROM rdf_stage_parts WHERE stage_id=?", (upload,)).fetchone() == (count,)

    def payloads():
        with closing(sqlite3.connect(database)) as db:
            tables = ["rdf_stage_parts", "rdf_publication_parts", "rdf_index_parts",
                      "rdf_part_content", "rdf_transfer_payload_parts"]
            return {
                table: db.execute(f"SELECT * FROM {table} ORDER BY 1,2").fetchall()
                for table in tables
                if db.execute("SELECT 1 FROM sqlite_schema WHERE name=?", (table,)).fetchone()
            }

    commit = f"{ROUTE}/{upload}/commit"
    with current_host(state) as origin:
        signed_post(origin, signer, commit, {}, 409)
        assert signed_post(origin, signer, f"{ROUTE}/{upload}/advance", {})["validated"] is False

    if quota_full:
        with closing(sqlite3.connect(database)) as db, db:
            db.execute(
                "INSERT INTO rdf_index_revisions(id,destination,source,bytes) VALUES('capacity',?,'capacity',?)",
                (DESTINATION, 128 * 1024 * 1024),
            )

    with current_host(state) as origin:
        def post(route, payload, **kw):
            return signed_post(origin, signer, route, payload, **kw)

        validate(post, commit)
        assert post(f"{ROUTE}/version", binding)["version"] == 0
        post(f"{ROUTE}/read", {**binding, "version": 1, "part": 0}, status=404)
        before = payloads()
        authorization = authorize(signer, origin, "POST", PROJECT + commit, b"{}")
        post(commit, {}, discard_receipt=True, authorization=authorization)
        receipt = post(commit, {}, authorization=authorization)
        after = payloads()
        changed = {table: len(set(rows) ^ set(after[table])) for table, rows in before.items()}
        assert receipt["version"] == 1
        assert post(commit, {}) == receipt
        assert post(old_commit, {}) == old_receipt
        assert post(f"{ROUTE}/read", {
            **previous_binding, "version": 1, "part": 0,
        })["turtle"].encode() == previous_part
        for number, part in enumerate(parts):
            assert post(f"{ROUTE}/read", {**binding, "version": 1, "part": number})["turtle"].encode() == part
        assert not any(changed.values()), f"{count} parts: final commit changed payload rows {changed}"
        assert post("/exports/turtle", {**binding, "mode": "import"})
        print(f"{count} parts, retained byte quota full={quota_full}, final payload rows changed={sum(changed.values())}")

    if quota_full:
        with closing(sqlite3.connect(database)) as db, db:
            assert db.execute("SELECT sum(bytes) FROM rdf_index_revisions").fetchone() == (128 * 1024 * 1024,)
            assert db.execute(
                "SELECT count(*) FROM rdf_transfer_payload_parts WHERE stage_id=?", (upload,),
            ).fetchone() == (count,)
            db.execute("UPDATE rdf_stages SET expires_at=0 WHERE id=?", (upload,))
        with current_host(state) as origin:
            signed_post(origin, signer, commit, {}, 404)
            assert signed_post(origin, signer, f"{ROUTE}/read", {
                **binding, "version": 1, "part": count - 1,
            })["turtle"].encode() == parts[-1]
            wait_for_stage_collection(database, upload)
            with closing(sqlite3.connect(database)) as db:
                assert db.execute(
                    "SELECT count(*) FROM rdf_transfer_payload_parts WHERE stage_id=?", (upload,),
                ).fetchone() == (count,)

            blocked_part = b"<urn:changed> <urn:p> <urn:o> .\n"
            blocked = signed_post(origin, signer, ROUTE, {
                **binding, "expected_version": 1, "manifest": manifest([blocked_part]),
            })["id"]
            signed_post(origin, signer, f"{ROUTE}/{blocked}/parts/0", blocked_part)
            blocked_commit = f"{ROUTE}/{blocked}/commit"
            validate(lambda route, payload, **kw: signed_post(origin, signer, route, payload, **kw),
                     blocked_commit)
            before = payloads()
            veto = signed_post(origin, signer, blocked_commit, {}, 409)
            assert veto["conflicts"][0]["reason"] == "importable content differs"
            assert payloads() == before
            assert signed_post(origin, signer, f"{ROUTE}/version", binding)["version"] == 1
            signed_post(origin, signer, f"{ROUTE}/{blocked}/abort", {})
            wait_for_stage_collection(database, blocked)
            with closing(sqlite3.connect(database)) as db:
                assert db.execute(
                    "SELECT count(*) FROM rdf_transfer_payload_parts WHERE stage_id=?", (blocked,),
                ).fetchone() == (0,)
            assert signed_post(origin, signer, f"{ROUTE}/read", {
                **binding, "version": 1, "part": count - 1,
            })["turtle"].encode() == parts[-1]


def wait_for_stage_collection(database, upload):
    deadline = monotonic() + 10
    while monotonic() < deadline:
        with closing(sqlite3.connect(database)) as db:
            if db.execute("SELECT 1 FROM rdf_stages WHERE id=?", (upload,)).fetchone() is None:
                return
        sleep(0.1)
    raise AssertionError("expired RDF stage was not collected")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--previous-native", type=Path)
    parser.add_argument("--previous-worker-config", type=Path)
    parser.add_argument("--previous-schema", type=int, choices=(44, 50, 54))
    parser.add_argument("--legacy-parts", type=int, choices=(1, 4), default=4)
    parser.add_argument("--index-quota-full", action="store_true")
    parser.add_argument("--deployment-read", action="store_true")
    parser.add_argument("--signer", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="tix-rdf-fence-") as state:
        open_host = (lambda path, **options: native(path, executable=args.native, **options)) if args.host == "native" else (
            lambda path, **options: worker(path, config=args.worker_config, **options))
        signer = args.signer or build_signer()
        previous = args.previous_native if args.host == "native" else args.previous_worker_config
        if args.deployment_read:
            deployment_read(open_host, state, signer)
        elif previous and args.previous_schema:
            previous_host = (lambda path: native(path, executable=previous)) if args.host == "native" else (
                lambda path: worker(path, config=previous))
            if args.previous_schema == 44:
                legacy_commit_rows(previous_host, open_host, state, signer, args.legacy_parts,
                                   args.index_quota_full)
            else:
                upgrade(previous_host, open_host, args.previous_schema, state, signer)
        else:
            exercise(open_host, state, signer)
