"""Signed, source-local schema preview tests on both disposable hosts."""

import argparse
from contextlib import closing
from functools import partial
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from time import time

from rdf_revision_index import ROUTE, manifest, project_db, validate_signed
from schema_registry import AUTH, COMPANY, KEY, OPERATOR, PUBLISH, build_signer, native, signed_post, worker

PREVIEW = "/schemas/preview"
BRANCH = KEY["scope"] + "trial/"
START = {**KEY, "branch": BRANCH, "step": 0, "id": "run"}


def put(origin, signer, destination, source, data):
    post = partial(signed_post, origin, signer)
    stage = post(ROUTE, {"destination": destination, "source": source, "expected_version": 0,
                         "manifest": manifest([data]), "policy": "trust_import"})["id"]
    path = f"{ROUTE}/{stage}"
    post(path + "/parts/0", data)
    validate_signed(origin, signer, path + "/commit")
    post(path + "/commit", {})


def exercise(host, state, signer):
    secret = f"{2:064x}"
    principal = subprocess.check_output([signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": secret}, text=True).strip()
    with host(state) as origin:
        root = partial(signed_post, origin, signer)
        preview = partial(root, PREVIEW, secret=secret)
        root("/bootstrap", {"recipient": OPERATOR}, 201)
        receipt = root(PUBLISH, {**KEY, "turtle": COMPANY})
        root("/grants", {"parent_id": "root-spec", "recipient": principal, "branch": KEY["scope"],
                         "id": "reader", "actions": ["read"], "delegable": False}, 201)
        grant = {"scope": BRANCH, "principal": principal, "enabled": True}
        root(AUTH, grant)
        types = b"".join(f"<urn:{i}> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:company:Employee> .\n".encode()
                         for i in range(65))
        put(origin, signer, BRANCH, "classes", types)
        first = preview(START)
        assert first == {"id": "run", "step": 1, "done": False, "complete": False,
                         "digest": receipt["digest"], "subjects": 64, "findings": 64}
        put(origin, signer, BRANCH[:-1] + "2/", "sibling", types)
        assert preview(START) == first
        next_page = {**START, "step": 1}
        root(PREVIEW, next_page, 409)
        preview({**START, "step": 2}, 409)
        preview({**START, "branch": BRANCH + "child/"}, 409)
        root(AUTH, {**grant, "enabled": False})
        preview(START, 403)
        preview(next_page, 403)
        root(AUTH, grant)
        last = preview(next_page)
        assert last == {**first, "step": 2, "done": True, "complete": True, "subjects": 65, "findings": 65}
        assert preview(next_page) == last
        preview(START, 409)
        put(origin, signer, BRANCH, "roles", b'<urn:0> <urn:company:role> "staff" .\n')
        preview(next_page, 409)
        request = {**START, "id": "separate"}
        for i in range(5):
            result = preview({**request, "step": i})
            if result["done"]:
                break
        assert result["complete"] and result["findings"] == 65 and result["subjects"] == 66
        root("/grants/reader/revoke", {})
        preview({**request, "step": i}, 403)
        root(PREVIEW, START)
    with closing(sqlite3.connect(project_db(state))) as db:
        expiry, = db.execute("SELECT expires_at FROM schema_previews WHERE actor=?", (OPERATOR,)).fetchone()
        assert 840 < expiry - time() <= 901
        db.execute("UPDATE schema_previews SET expires_at=1")
        # A full expired actor queue must not block cleanup of another full queue.
        for actor, expires, count in [(OPERATOR, 1, 15), ("older", 0, 16)]:
            db.executemany("INSERT INTO schema_previews VALUES (?,?,?,'{}')",
                           [(actor, str(n), expires) for n in range(count)])
        db.execute("UPDATE rdf_index_revisions SET ready=0 WHERE destination=?", (BRANCH,))
        db.commit()
    with host(state) as origin:
        signed_post(origin, signer, PREVIEW, {**START, "step": 1}, 409)
        incomplete = signed_post(origin, signer, PREVIEW, {**START, "id": "missing"})
        assert incomplete["done"] and not incomplete["complete"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--native", type=lambda p: Path(p).resolve())
    parser.add_argument("--worker-config", type=lambda p: Path(p).resolve())
    args = parser.parse_args()
    host = (partial(native, executable=args.native) if args.host == "native"
            else partial(worker, config=args.worker_config))
    with TemporaryDirectory() as root:
        exercise(host, Path(root) / "state", build_signer())
    print(args.host, "schema preview passed")
