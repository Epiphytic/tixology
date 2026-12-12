"""Signed schema rollback."""

import argparse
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
from schema_activation import ACT, GET


def exercise(host, state, signer):
    secret = f"{2:064x}"
    key = subprocess.check_output([signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": secret}, text=True).strip()
    child = BRANCH + "child/"
    target = {"branch": child}
    back, clear, history = "/schemas/rollback", "/schemas/clear", "/schemas/history"
    grant = {"scope": child, "principal": key, "enabled": True}
    with host(state) as origin:
        root = partial(signed_post, origin, signer)
        user = partial(root, secret=secret)
        root("/bootstrap", {"recipient": OPERATOR}, 201)
        root(PUBLISH, {**KEY, "turtle": COMPANY})
        reader = {"parent_id": "root-spec", "recipient": key, "branch": KEY["scope"],
                  "id": "reader", "actions": ["read"], "delegable": False}
        root("/grants", reader, 201)
        root(AUTH, grant)
        root(PREVIEW, START)
        req = {**KEY, "branch": BRANCH, "id": "parent", "mode": "enforce",
               "preview": "run", "expected_generation": 0}
        parent = root(ACT, req)
        user(PREVIEW, {**START, **target})
        local = {**req, **target, "mode": "warn", "id": "first"}
        first = user(ACT, local)
        user(ACT, {**local, "expected_generation": 1, "mode": "enforce", "id": "second"})
        restore = {**target, "expected_generation": 2, "id": "back", "source_generation": 1, "preview": "run"}
        user(back, {**restore, "preview": "absent"}, 409)
        restored = user(back, restore)
        assert restored == {**first, "generation": 3}
        assert user(GET, target)["pin"] == restored
        user(back, {**restore, "id": "race"}, 409)
        root(back, {**restore, "branch": BRANCH, "expected_generation": 1, "source_generation": 2}, 409)
        drop = {**target, "expected_generation": 3, "id": "drop"}
        user(clear, drop, 409)
        drop = {**drop, "preview": "run"}
        tomb = {"kind": "clear", "generation": 4}
        user(clear, {**drop, "id": "back"}, 409)
        assert user(clear, drop) == tomb
        assert user(GET, target)["pin"] == parent
        user(clear, {**drop, "id": "empty", "expected_generation": 4}, 409)
        user(ACT, {**local, "id": "again", "expected_generation": 4})
        user(back, {**restore, "id": "bad", "expected_generation": 5, "source_generation": 4}, 409)
        assert user(history, target)["entries"][0]["generation"] == 5
        user(history, {**target, "before": 2**53}, 400)
        page = user(history, {**target, "before": 5})
        assert page["entries"][:2] == [tomb, {"kind": "rollback", "generation": 3,
                                           "source_generation": 1, "pin": restored}]
        assert page["next"] is None
        put(origin, signer, child, "bad", b"<urn:x> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:company:Employee> .\n")
        dirty = {**drop, "id": "dirty", "expected_generation": 5}
        user(clear, dirty, 409)
        assert user(PREVIEW, {**START, **target, "id": "dirty"})["findings"] == 1
        user(clear, {**dirty, "preview": "dirty"}, 409)
    with closing(sqlite3.connect(project_db(state))) as db:
        db.execute("UPDATE schema_previews SET expires_at=0")
        db.commit()
    with host(state) as origin:
        root = partial(signed_post, origin, signer)
        user = partial(root, secret=secret)
        assert user(clear, drop) == tomb
        assert user(back, restore) == restored
        root(AUTH, {**grant, "enabled": False})
        user(history, target, 403)
        user(clear, drop, 403)
        root(AUTH, grant)
        root("/grants/reader/revoke", {})
        root("/grants", {**reader, **target, "id": "local"}, 201)
        user(back, restore, 403)
        user(clear, drop, 403)
        user(clear, dirty, 409)
        assert user(history, target) == {"entries": [tomb], "next": None}
        root(clear, {"branch": BRANCH, "id": "unpin", "expected_generation": 1})
        assert root(GET, {"branch": BRANCH}) == {"pin": None}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--native", type=lambda p: Path(p).resolve())
    parser.add_argument("--worker-config", type=lambda p: Path(p).resolve())
    args = parser.parse_args()
    host = (partial(native, executable=args.native) if args.host == "native"
            else partial(worker, config=args.worker_config))
    with TemporaryDirectory() as folder:
        exercise(host, Path(folder) / "state", build_signer())
    print(args.host, "schema rollback passed")
