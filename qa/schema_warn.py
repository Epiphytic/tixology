"""Exercise opted-in, transient inline import warnings on disposable hosts."""
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from functools import partial

from schema_enforce import ACT, BRANCH, CLAIM, PREVIEW, START, project_db, run, signed_post, validate
from schema_proposal import reviewer, submit
from schema_stage_enforce import setup, upload


def replay(send, route):
    receipt = send(route, {})
    assert '"warnings":' not in json.dumps(receipt)
    assert send(route, {}) == receipt
    return receipt


def exercise(host, state, signer):
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        pin = setup(post)
        user = reviewer(post, signer, 2)
        warn = {**pin, "mode": "warn"}
        assert post(ACT, warn) == post(ACT, warn)
        body = {"destination": BRANCH, "source": "inbox", "format": "turtle",
                "content": CLAIM, "policy": "trust_import"}
        created = {"created": 1, "updated": 0, "skipped": 0}
        skipped = {"created": 0, "updated": 0, "skipped": 1}
        warning = {"count": 1, "complete": True}
        assert post("/imports", body) == {**created, "warnings": warning}
        assert post("/imports", body) == skipped
        assert user("/imports", {**body, "source": "hidden"}) == created

        invalid = b"<urn:item> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:research:Claim> .\n"
        for writer, source in [(user, "staged"), (post, "visible-stage")]:
            commit = upload(writer, source, invalid)
            validate(writer, commit)
            assert replay(writer, commit)["version"] == 1
        assert replay(post, submit(user, "review", invalid) + "/approve")["outcome"] == "approved"
        edit = {"destination": BRANCH, "source": "direct", "expected_version": 0, "content": CLAIM}
        proposal = user("/proposals", {"kind": "ontology_edit", "edits": [edit]}, 201)["id"]
        assert replay(post, f"/proposals/{proposal}/approve")["outcome"] == "approved"

        many = " ".join(f"<urn:x{i}> a <urn:research:Claim> ." for i in range(33))
        assert post("/imports", {**body, "source": "limit", "content": many}) == {
            **created, "warnings": {"complete": False}}
        child = BRANCH + "publication/"
        post(PREVIEW, {**START, "name": "research", "id": "child", "branch": child})
        post(ACT, {**pin, "id": "child", "branch": child, "preview": "child"})
        publish = {**body, "destination": child}
        post("/imports", publish, 422)
        cited = CLAIM + " <urn:item> <urn:research:evidence> <urn:passage> ."
        assert post("/imports", {**publish, "content": cited}) == created
        evidence = "<urn:passage> <urn:text> \"source text\" ."
        assert post("/imports", {**publish, "source": "book", "content": evidence}) == created
        assert b"source text" in user("/exports/turtle", {"destination": child, "source": "book", "mode": "import"})
        assert post("/imports", {**body, "content": cited}) == {"created": 0, "updated": 1, "skipped": 0}
        assert post("/imports", body)["warnings"] == warning

        record = BRANCH + "record/"
        post(PREVIEW, {**START, "name": "research", "id": "record", "branch": record})
        record_pin = {**warn, "branch": record, "preview": "record", "id": "legacy", "writes": False}
        receipt = post(ACT, record_pin)
        del record_pin["writes"]
        assert "writes" not in receipt and post(ACT, record_pin) == receipt
        assert post("/imports", {**body, "destination": record}) == created

        restore = BRANCH + "restore/"
        post(PREVIEW, {**START, "name": "research", "id": "restore", "branch": restore})
        activation = {**warn, "branch": restore, "id": "warning", "preview": "restore"}
        original = post(ACT, activation)
        post(ACT, {**activation, "mode": "enforce", "id": "strict", "expected_generation": 1})
        post("/imports", {**body, "destination": restore}, 422)
        back = {"branch": restore, "preview": "restore", "expected_generation": 2,
                "source_generation": 1, "id": "back"}
        assert post("/schemas/rollback", back) == {**original, "generation": 3}
        assert post("/imports", {**body, "destination": restore}) == {**created, "warnings": warning}

        race = BRANCH + "race/"
        post(PREVIEW, {**START, "name": "research", "id": "race", "branch": race})
        activate = {**pin, "id": "race", "branch": race, "preview": "race"}
        with ThreadPoolExecutor(2) as pool:
            future = pool.submit(post, ACT, activate, (200, 409))
            result = post("/imports", {**body, "destination": race}, (200, 422))
            if "generation" in future.result():
                assert "error" in result
            else:
                assert result == {**created, "warnings": warning}

    with host(state) as origin:
        assert signed_post(origin, signer, "/imports", body) == skipped

    with closing(sqlite3.connect(project_db(state))) as db:
        db.execute("DROP TRIGGER schema_versions_no_update")
        db.execute("UPDATE schema_versions SET digest='wrong'")
        db.commit()
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        assert post("/imports", {**body, "source": "broken"}) == {
            **created, "warnings": {"complete": False}}
        assert post("/imports", {**body, "source": "opaque"}, secret=f"{2:064x}") == created


if __name__ == "__main__":
    run(exercise)
