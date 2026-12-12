"""Exercise signed schema pins on disposable hosts."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from functools import partial
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory

from schema_preview import BRANCH, PREVIEW, START, put
from schema_registry import (
    AUTH, COMPANY, KEY, OPERATOR, PUBLISH, build_signer, native, project_db, signed_post, worker,
)

ACT = "/schemas/activate"
GET = "/schemas/effective"


def exercise(host, state, signer):
    secret = f"{2:064x}"
    principal = subprocess.check_output([signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": secret}, text=True).strip()
    child = BRANCH + "child/"
    leaf = {"branch": child + "leaf/"}
    grant = {"scope": BRANCH, "principal": principal, "enabled": True}
    with host(state) as origin:
        root = partial(signed_post, origin, signer)
        user = partial(root, secret=secret)
        root("/bootstrap", {"recipient": OPERATOR}, 201)
        digest = root(PUBLISH, {**KEY, "turtle": COMPANY})["digest"]
        assert root(GET, leaf) == {"pin": None}
        reader = {"parent_id": "root-spec", "recipient": principal, "branch": KEY["scope"],
                  "id": "reader", "actions": ["read"], "delegable": False}
        root("/grants", reader, 201)
        root(AUTH, grant)
        req = {**KEY, "branch": BRANCH, "mode": "warn", "expected_generation": 0, "preview": "run", "id": "one"}
        user(PREVIEW, START)
        root(ACT, req, 409)
        user(ACT, {**req, "mode": "bad"}, 400)
        first = user(ACT, req)
        assert first == {**KEY, "branch": BRANCH, "generation": 1, "digest": digest, "mode": "warn"}
        assert user(GET, leaf) == {"pin": first}
        user(ACT, {**req, "mode": "enforce"}, 409)
        root(AUTH, {**grant, "enabled": False})
        user(ACT, req, 403)
        root(AUTH, grant)
        second = {**req, "mode": "enforce", "expected_generation": 1, "id": "two"}
        root(PREVIEW, START)
        put(origin, signer, child, "bad", b"<urn:x> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:company:Employee> .\n")
        root(ACT, second, 409)
        assert root(PREVIEW, {**START, "id": "parent"})["findings"] == 1
        sub = {**second, "branch": child, "preview": "sub", "expected_generation": 0}
        root(PREVIEW, {**START, "branch": child, "id": "sub"})
        root(ACT, sub, 409)
        pin = root(ACT, {**sub, "mode": "warn"})
        assert root(GET, leaf) == {"pin": pin}
        root(ACT, {**second, "preview": "parent", "mode": "warn", "id": "old"}, 409)
        assert root(PREVIEW, {**START, "id": "before"})["subjects"] == 0
        pin = root(ACT, {**sub, "mode": "warn", "expected_generation": 1, "id": "child"})
        root(ACT, {**second, "preview": "before", "id": "stale"}, 409)
        assert root(PREVIEW, {**START, "id": "clean"})["subjects"] == 0
        writes = [{**second, "id": i, "preview": "clean"} for i in ("a", "b")]
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda r: root(ACT, r, (200, 409)), writes))
        assert sum("generation" in x for x in results) == 1
        winner = next(i for i, r in enumerate(results) if "generation" in r)
        assert results[winner] == {**first, "mode": "enforce", "generation": 2}
        assert root(GET, leaf) == {"pin": pin}
        root("/grants/reader/revoke", {})
        root("/grants", {**reader, **leaf, "id": "leaf"}, 201)
        assert user(GET, leaf) == {"pin": None}
    with closing(sqlite3.connect(project_db(state))) as db:
        db.execute("UPDATE schema_previews SET expires_at=0")
        db.commit()
        for sql in ["DELETE FROM schema_activations", "UPDATE schema_activations SET generation=9"]:
            try:
                db.execute(sql)
            except sqlite3.IntegrityError as error:
                assert "immutable" in str(error)
            else:
                raise AssertionError(sql)
    with host(state) as origin:
        root = partial(signed_post, origin, signer)
        assert root(ACT, writes[winner]) == results[winner]
        root(ACT, {**writes[winner], "id": "late", "expected_generation": 2}, 409)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--native", type=lambda p: Path(p).resolve())
    parser.add_argument("--worker-config", type=lambda p: Path(p).resolve())
    args = parser.parse_args()
    host = (partial(native, executable=args.native) if args.host == "native"
            else partial(worker, config=args.worker_config))
    with TemporaryDirectory() as folder:
        exercise(host, Path(folder) / "state", build_signer())
    print(args.host, "schema activation passed")
