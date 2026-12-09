"""Check staged RDF validation and publication on a disposable local host."""

import argparse
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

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

    def stage(version, parts):
        upload = post(ROUTE, {
            "destination": DESTINATION, "source": "retract", "expected_version": version,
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

    old = b'<urn:example> <urn:predicate> "typed"^^<urn:tixology:node:rdf-revision-index:ref> .\n'
    initial = stage(0, [old])
    commit = f"{ROUTE}/{initial}/commit"
    validate(post, commit)
    post(commit, {})

    retraction = stage(1, [])
    commit = f"{ROUTE}/{retraction}/commit"
    validate(post, commit)
    signed_post(origin, signer, "/grants/reference/revoke", {})
    post(commit, {}, 409)
    denied = validate(post, commit, error=404)
    assert denied["error"] == "node not found"
    assert post(f"{ROUTE}/version", {"source": "retract", "destination": DESTINATION})["version"] == 1
    assert signed_post(origin, signer, f"{ROUTE}/read", {
        "source": "retract", "destination": DESTINATION, "version": 1, "part": 0,
    })["turtle"].encode() == old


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
        assert schema_version(db) == 55
    print(f"schema {previous_schema} -> 55, preserved prior head and open upload")


def legacy_commit_rows(previous_host, current_host, state, signer, count):
    parts = pack([f'<urn:legacy:{i}> <urn:p> <urn:o> .\n'.encode()
                  for i in range(count * 256)])
    assert len(parts) == count
    binding = {"destination": DESTINATION, "source": "legacy-upload"}
    with previous_host(state) as origin:
        signed_post(origin, signer, "/bootstrap", {"recipient": OPERATOR}, 201)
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
            return {table: db.execute(f"SELECT * FROM {table} ORDER BY 1,2").fetchall()
                    for table in ("rdf_stage_parts", "rdf_publication_parts", "rdf_index_parts", "rdf_part_content")}

    with current_host(state) as origin:
        def post(route, payload, **kw):
            return signed_post(origin, signer, route, payload, **kw)

        commit = f"{ROUTE}/{upload}/commit"
        post(commit, {}, status=409)
        validate(post, commit)
        assert post(f"{ROUTE}/version", binding)["version"] == 0
        post(f"{ROUTE}/read", {**binding, "version": 1, "part": 0}, status=404)
        before = payloads()
        receipt = post(commit, {})
        after = payloads()
        changed = {table: len(set(rows) ^ set(after[table])) for table, rows in before.items()}
        assert receipt["version"] == 1
        assert post(commit, {}) == receipt
        for number, part in enumerate(parts):
            assert post(f"{ROUTE}/read", {**binding, "version": 1, "part": number})["turtle"].encode() == part
        assert not any(changed.values()), f"{count} parts: final commit changed payload rows {changed}"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--previous-native", type=Path)
    parser.add_argument("--previous-worker-config", type=Path)
    parser.add_argument("--previous-schema", type=int, choices=(44, 50, 54))
    parser.add_argument("--legacy-parts", type=int, choices=(1, 4), default=4)
    parser.add_argument("--signer", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="tix-rdf-fence-") as state:
        open_host = (lambda path: native(path, executable=args.native)) if args.host == "native" else (
            lambda path: worker(path, config=args.worker_config))
        signer = args.signer or build_signer()
        previous = args.previous_native if args.host == "native" else args.previous_worker_config
        if previous and args.previous_schema:
            previous_host = (lambda path: native(path, executable=previous)) if args.host == "native" else (
                lambda path: worker(path, config=previous))
            if args.previous_schema == 44:
                legacy_commit_rows(previous_host, open_host, state, signer, args.legacy_parts)
            else:
                upgrade(previous_host, open_host, args.previous_schema, state, signer)
        else:
            exercise(open_host, state, signer)
