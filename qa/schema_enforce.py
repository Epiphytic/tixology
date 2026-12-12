"""Check signed opt-in enforcement on disposable hosts."""
import argparse
import sqlite3
import subprocess
from contextlib import closing
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory

from schema_activation import ACT, BRANCH, KEY, OPERATOR, PREVIEW, PUBLISH, START, build_signer, native, signed_post, worker
from schema_registry import RESEARCH
from schema_dry_run import CLAIM, snapshot
from rdf_revision_index import ROUTE, manifest, validate, project_db


def exercise(host, state, signer):
    key = {**KEY, "name": "research"}
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        post("/bootstrap", {"recipient": OPERATOR}, 201)
        post(PUBLISH, {**key, "turtle": RESEARCH})
        secret = f"{2:064x}"
        principal = subprocess.check_output([signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": secret}, text=True).strip()
        user = partial(post, secret=secret)
        post("/grants", {"parent_id": "root-spec", "recipient": principal, "branch": BRANCH,
                         "id": "writer", "actions": ["read", "write", "suggest"], "delegable": False}, 201)
        cited = CLAIM + " <urn:item> <urn:research:evidence> <urn:citation> ."

        def edit(source, content):
            return {"destination": BRANCH, "source": source, "expected_version": 0, "content": content}

        def upload(send, source, **options):
            data = b"<urn:x> <urn:p> <urn:o> .\n"
            stage = send(ROUTE, {"destination": BRANCH, "source": source, "expected_version": 0,
                                 "manifest": manifest([data]), **options})["id"]
            path = f"{ROUTE}/{stage}"
            send(path + "/parts/0", data)
            validate(send, path + "/commit")
            return path + "/commit"

        proposal = user("/proposals", {"kind": "ontology_edit", "edits": [
            edit("good", cited), edit("bad", CLAIM)]}, 201)["id"]
        approval = f"/proposals/{proposal}/approve"
        pending = user(upload(user, "review", mode="proposal"), {})["result"]["proposal"]
        staged = upload(post, "stage", policy="trust_import")
        hidden = upload(user, "hidden", policy="trust_import")
        post(PREVIEW, {**START, **key})
        legacy = {**key, "branch": BRANCH, "mode": "enforce", "expected_generation": 0,
                  "preview": START["id"], "id": "record"}
        first = post(ACT, legacy)
        assert "writes" not in first and post(ACT, {**legacy, "writes": False}) == first
        activation = {**legacy, "expected_generation": 1, "id": "apply", "writes": True}
        post(ACT, {**activation, "mode": "unknown"}, 400)
        pin = post(ACT, activation)
        assert pin == {**first, "generation": 2, "writes": True}
        post(ACT, {**activation, "writes": False}, 409)
        body = {"format": "turtle", "destination": BRANCH, "source": "inline",
                "content": CLAIM, "policy": "trust_import"}
        before = snapshot(state)
        assert "/imports/validate" in post("/imports", body, 422)["error"]
        assert user("/imports", body, 422) == {"error": "graph write rejected"}
        post(approval, {}, 422)
        post(staged, {}, 409)
        assert user(hidden, {}, 422) == {"error": "graph write rejected"}
        post(f"/proposals/{pending}/approve", {}, 428)
    assert snapshot(state) == before
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        back = {"branch": BRANCH, "preview": START["id"], "expected_generation": 2,
                "source_generation": 1, "id": "off"}
        assert post("/schemas/rollback", back) == {**first, "generation": 3}
        on = {**back, "expected_generation": 3, "source_generation": 2, "id": "on"}
        assert post("/schemas/rollback", on) == {**pin, "generation": 4}
        post("/imports", body, 422)
        child = BRANCH + "child/"
        post(PREVIEW, {**START, **key, "id": "child", "branch": child})
        post(ACT, {**legacy, "id": "child", "branch": child, "preview": "child"})
        assert post("/imports", {**body, "destination": child})["created"] == 1
        assert post("/imports", {**body, "content": cited})["created"] == 1
        assert post("/imports", {**body, "content": cited})["skipped"] == 1
        post(PREVIEW, {**START, **key, "id": "later"})
        post("/schemas/rollback", {**back, "id": "last", "preview": "later", "expected_generation": 4})
        assert post("/imports", body)["updated"] == 1
        assert post(approval, {})["outcome"] == "approved"
        validate(post, staged)
        post(staged, {})
        assert post(f"/proposals/{pending}/approve", {})["outcome"] == "approved"
        other = KEY["scope"] + "other/"
        post(PREVIEW, {**START, **key, "id": "other", "branch": other})
        post(ACT, {**activation, "branch": other, "expected_generation": 0, "id": "other", "preview": "other"})
    with closing(sqlite3.connect(project_db(state))) as db:
        db.execute("DROP TRIGGER schema_versions_no_update")
        db.execute("UPDATE schema_versions SET digest='wrong'")
        db.commit()
    with host(state) as origin:
        signed_post(origin, signer, "/imports", {**body, "destination": other, "content": cited}, 422)


def run(check):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--native", type=lambda p: Path(p).resolve())
    parser.add_argument("--worker-config", type=lambda p: Path(p).resolve())
    args = parser.parse_args()
    host = (partial(native, executable=args.native) if args.host == "native"
            else partial(worker, config=args.worker_config))
    with TemporaryDirectory() as folder:
        check(host, Path(folder) / "state", build_signer())
    print(args.host, "schema enforcement passed")


if __name__ == "__main__":
    run(exercise)
