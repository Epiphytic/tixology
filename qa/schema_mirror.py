"""Signed mirror coverage for immutable vocabulary and shape publications."""
from contextlib import closing
from functools import partial
import sqlite3
import subprocess

from rdf_mirror_capture import (
    GRAPH, MIRROR, PROJECT, PUBLISHER_SECRET, QUOTA_BYTES, SCOPE, SIBLING, binding,
    mirror_authority, pending, write,
)
from schema_enforce import run
from schema_registry import COMPANY, KEY, OPERATOR, PUBLISH, READ, RESEARCH, project_db, signed_post

SOURCE = '\x1fschema:["company","v1"]'
FIRST = {**KEY, "scope": GRAPH["destination"], "turtle": COMPANY}
SECOND = {**FIRST, "version": "v2", "turtle": RESEARCH}


def exercise(host, state, signer):
    publisher = subprocess.check_output(
        [signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": PUBLISHER_SECRET}, text=True,
    ).strip()

    def bind(post):
        post(MIRROR + "/bind", binding(publisher), secret=PUBLISHER_SECRET)

    def snapshots(post):
        return [[(s["destination"], s["source"], s["version"]) for s in event["snapshots"]]
                for event in pending(post)["events"]]

    ordinary = (GRAPH["destination"], SOURCE[1:], 1)
    first = (GRAPH["destination"], SOURCE, 1)
    second = (GRAPH["destination"], SOURCE.replace("v1", "v2"), 1)
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        post("/bootstrap", {"recipient": OPERATOR}, 201)
        post("/grants", {"id": "reader", "parent_id": "root-spec", "recipient": publisher,
                         "branch": SCOPE, "actions": ["read"], "delegable": False}, 201)
        mirror_authority(post, publisher, True)
        write(post, "real", {**GRAPH, "source": ordinary[1]})
        write(post, "forbidden", {**GRAPH, "source": SOURCE}, 400)
        post("/nodes", {"id": "private", "path": SIBLING["destination"], "title": "Private"}, 201)
        iri = f"<urn:tixology:node:{PROJECT.rsplit('/', 1)[1]}:private>"
        linked = {**FIRST, "name": "linked", "turtle": COMPANY.replace("c:Employee", iri)}
        post(PUBLISH, {**linked, "version": "hidden"})
        post(PUBLISH, FIRST)
        post(PUBLISH, {**FIRST, "scope": SIBLING["destination"]})
        bind(post)
        baseline = snapshots(post)
        receipt = post(PUBLISH, SECOND)
        assert snapshots(post)[1:] == [[second]], snapshots(post)
        assert baseline == [[first, ordinary]], baseline
        assert post(PUBLISH, {**SECOND, "turtle": RESEARCH + "\n"}) == receipt
        post(PUBLISH, {**SECOND, "turtle": COMPANY}, 409)
        post(PUBLISH, {**SECOND, "scope": SIBLING["destination"]})
        post(PUBLISH, {**linked, "version": "still-hidden"})
        assert snapshots(post) == [baseline[0], [second]]

    with closing(sqlite3.connect(project_db(state))) as db, db:
        assert db.execute("SELECT count(*) FROM import_graphs").fetchone() == (1,)
        assert db.execute("""
            SELECT source, inline_turtle FROM rdf_mirror_snapshots
            WHERE source IN (?,?) ORDER BY source
        """, (SOURCE, second[1])).fetchall() == [(SOURCE, COMPANY), (second[1], RESEARCH)]
        db.execute("""CREATE TRIGGER fail_schema BEFORE INSERT ON rdf_mirror_snapshots
                      BEGIN SELECT RAISE(ABORT,'rollback'); END""")

    third = {**FIRST, "version": "v3"}
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        post(PUBLISH, third, 500)
        post(READ, {**KEY, "version": "v3", "scope": first[0], "branch": first[0]}, 404)
        assert snapshots(post) == [baseline[0], [second]]

    with closing(sqlite3.connect(project_db(state))) as db, db:
        db.execute("DROP TRIGGER fail_schema")
        db.execute("UPDATE rdf_mirror_bindings SET used_bytes=?", (QUOTA_BYTES,))
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        post(PUBLISH, third)
        assert pending(post)["coverage"] == "interrupted"
        assert snapshots(post) == [baseline[0], [second]]
        post(MIRROR + "/unbind", {"scope": SCOPE}, secret=PUBLISHER_SECRET)
        bind(post)
        assert snapshots(post) == [[first, second, (first[0], SOURCE.replace("v1", "v3"), 1), ordinary]]

        post("/grants", {"id": "more", "parent_id": "root-spec", "recipient": publisher,
                         "branch": SIBLING["destination"], "actions": ["read"], "delegable": False}, 201)
        post(PUBLISH, linked)
        assert snapshots(post)[1:] == [[(first[0], SOURCE.replace("company", "linked"), 1)]]
        post("/grants/more/revoke", {})
        post(MIRROR + "/pending", {"scope": SCOPE}, 403, secret=PUBLISHER_SECRET)
        post(MIRROR + "/unbind", {"scope": SCOPE}, secret=PUBLISHER_SECRET)

    # Simulate the pre-registry table set for baseline enumeration.
    with closing(sqlite3.connect(project_db(state))) as db, db:
        db.execute("DROP TABLE schema_versions")
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        bind(post)
        assert snapshots(post) == [[ordinary]]


if __name__ == "__main__":
    run(exercise)
