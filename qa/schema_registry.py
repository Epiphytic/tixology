"""Signed schema registry behavior on disposable native and workerd hosts."""

import argparse
from contextlib import closing
from functools import partial
import json
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory

from rdf_revision_index import OPERATOR, build_signer, project_db, signed_post
from run import native, worker

FIXTURES = Path(__file__).parent / "fixtures/schemas"
COMPANY = (FIXTURES / "company.ttl").read_text()
RESEARCH = (FIXTURES / "research.ttl").read_text()
KEY = {"scope": "/spec/example/", "name": "company", "version": "v1"}
PUBLISH = "/schemas/publish"
READ = "/schemas/read"
AUTH = "/schemas/authority"


def exercise(host, state, signer):
    key = f"{2:064x}"
    principal = subprocess.check_output(
        [signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": key}, text=True,
    ).strip()
    with host(state) as origin:
        root = partial(signed_post, origin, signer)
        user = partial(root, secret=key)
        root("/bootstrap", {"recipient": OPERATOR}, status=201)
        scope = KEY["scope"]
        grant = {"scope": scope, "principal": principal, "enabled": True}
        data = {**KEY, "turtle": COMPANY}
        lookup = {**KEY, "branch": scope + "sub/"}
        root(AUTH, grant)
        user(PUBLISH, data, 403)
        root(AUTH, {**grant, "enabled": False})
        root("/grants", {
            "id": "author", "parent_id": "root-spec", "recipient": principal,
            "branch": scope, "actions": ["read", "write"], "delegable": False,
        }, 201)
        user(PUBLISH, data, 403)
        user(AUTH, grant, 403)
        root(AUTH, grant)
        user(PUBLISH, {**data, "turtle": COMPANY + "<urn:x> <urn:y> 1 ."}, 400)
        user(READ, lookup, 404)
        for bad in ["", "a/b", "x\u0000", "a" * 65]:
            user(PUBLISH, {**data, "name": bad}, 400)
        receipt = user(PUBLISH, data)
        assert receipt == {**KEY, "digest": "60bf175e5c34059ecf26f81c03921f6b8b70551365a22a3f21a4dd3266d276af"}
        assert root(PUBLISH, {**data, "turtle": COMPANY.replace("_:role", "_:r")}) == receipt
        user(PUBLISH, {**data, "turtle": RESEARCH}, 409)
        assert user(READ, lookup) == {**receipt, "turtle": COMPANY}
        root(READ, {**lookup, "branch": "/spec/example2/"}, 400)
        hidden = "/spec/example2/"
        request = {**KEY, "scope": hidden, "branch": hidden}
        denied = user(READ, request, 403)
        other = {**data, "scope": hidden, "turtle": RESEARCH}
        root(PUBLISH, other)
        assert user(READ, request, 403) == denied
        user(PUBLISH, other, 403)
        assert user(READ, lookup) == {**receipt, "turtle": COMPANY}
        child = {**data, "scope": lookup["branch"], "version": "v2", "turtle": RESEARCH}
        assert user(PUBLISH, child)["digest"] != receipt["digest"]
        root(AUTH, {**grant, "enabled": False})
        user(PUBLISH, data, 403)
        user(PUBLISH, child, 403)
        assert user(READ, lookup)["turtle"] == COMPANY
        samples = []
        padded = {**data, "version": "large"}
        padded["turtle"] += " " * (65536 - len(json.dumps(padded).encode()))
        root(PUBLISH, {**padded, "turtle": padded["turtle"] + " "}, 413)
        for _ in range(10):
            root(PUBLISH, padded, samples=samples)
        print("10 signed 64 KiB publications including 9 replays in ms", samples)
    with closing(sqlite3.connect(project_db(state))) as db:
        for sql in ["DELETE FROM schema_versions", "UPDATE schema_versions SET version='x'"]:
            try:
                db.execute(sql)
            except sqlite3.IntegrityError as e:
                assert "immutable" in str(e)
            else:
                raise AssertionError(sql)
    with host(state) as origin:
        assert signed_post(origin, signer, READ, lookup)["turtle"] == COMPANY


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--native", type=lambda p: Path(p).resolve())
    parser.add_argument("--worker-config", type=lambda p: Path(p).resolve())
    parser.add_argument("--signer", type=lambda p: Path(p).resolve())
    args = parser.parse_args()
    host = (partial(native, executable=args.native) if args.host == "native"
            else partial(worker, config=args.worker_config))
    with TemporaryDirectory(prefix="tix-schemas-") as root:
        exercise(host, Path(root) / "state", args.signer or build_signer())
    print(args.host, "schema registry passed")
