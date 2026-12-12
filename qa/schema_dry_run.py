"""Verify signed candidate-only validation on disposable SQLite and workerd hosts."""

import argparse
from contextlib import closing
import json
import sqlite3
import subprocess
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory

from schema_activation import ACT, BRANCH, KEY, OPERATOR, PREVIEW, PUBLISH, START, build_signer, native, signed_post, worker
from schema_registry import RESEARCH, project_db
from schema_preview import put
from rdf_revision_index import PROJECT, SECRET, authorize

DRY = "/imports/validate"
CLAIM = '<urn:item> a <urn:research:Claim> ; <urn:research:statement> "text" .'
ABSENT = {"pin": None, "applied": False, "findings": []}


def snapshot(state):
    with closing(sqlite3.connect(project_db(state))) as db:
        return {name: db.execute(f'SELECT * FROM "{name}"').fetchall()
                for name, in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")
                if not name.startswith(("_cf_", "sqlite_"))}


def exercise(host, state, signer):
    secret = f"{2:064x}"
    principal = subprocess.check_output([signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": secret}, text=True).strip()
    key = {**KEY, "name": "research"}
    cited = CLAIM + " <urn:item> <urn:research:evidence> <https://example.invalid/passage> ."
    finding = {"subject": "<urn:item>", "class": "urn:research:Claim",
               "path": "urn:research:evidence", "code": "min", "term": None}
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        post("/bootstrap", {"recipient": OPERATOR}, 201)
        payload = {"destination": BRANCH, "content": CLAIM}
        assert post(DRY, payload) == ABSENT
        post(DRY, payload, 403, secret=secret)
        post("/grants", {"parent_id": "root-spec", "recipient": principal, "branch": BRANCH,
                         "id": "candidate", "actions": ["read"], "delegable": False}, 201)
        assert post(DRY, payload, secret=secret) == ABSENT
        post(PUBLISH, {**key, "turtle": RESEARCH})
        for gen, mode in enumerate(("warn", "enforce")):
            post(PREVIEW, {**START, **key, "id": mode})
            pin = post(ACT, {**key, "branch": BRANCH, "mode": mode, "expected_generation": gen,
                             "preview": mode, "id": mode})
            assert post(DRY, payload, secret=secret) == ABSENT
            expected = {"pin": pin, "applied": True, "findings": [finding], "would_reject": mode == "enforce"}
            assert post(DRY, payload) == expected
            assert post(DRY, {**payload, "content": cited}) == {**expected, "findings": [], "would_reject": False}

        put(origin, signer, BRANCH, "separate", b"<urn:item> <urn:research:evidence> <urn:cite> .\n")
        assert post(DRY, payload) == expected

    before = snapshot(state)
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        auth = authorize(signer, origin, "POST", PROJECT + DRY, json.dumps(payload).encode(), SECRET)
        for _ in range(2):
            assert post(DRY, payload, authorization=auth) == expected

        def check(content, status=200):
            return post(DRY, {**payload, "content": content}, status)

        post(DRY, {**payload, "format": "turtle"}, 400)
        post(DRY, {**payload, "destination": "/task/private/"}, 400)
        check("invalid turtle", 400)
        check(" " * 65536, 413)
        prefix = "@prefix p: <urn:" + "x" * 256 + "> . "
        check(prefix + "p:a p:b p:c ." * 400, 413)
        assert [f["subject"] for f in check(CLAIM + CLAIM.replace("item", "a"))["findings"]] == [
            "<urn:a>", "<urn:item>"]
        rows = ",".join(map(str, range(1024)))
        check(f"<x:a> <x:b> {rows} .")
        check(f"<x:a> <x:b> {rows},1024 .", 413)
        anonymous = CLAIM.replace("<urn:item>", "[]")
        assert check(anonymous) == check(anonymous) == {**expected, "findings": [{**finding, "subject": "_:b0"}]}
        statements = "".join(CLAIM.replace("item", str(i)) for i in range(64))
        assert len(check(statements)["findings"]) == 64
        check(statements + CLAIM, 413)
        check("<x:a> <x:b> 1 ." * 2048)
        check("<x:a> <x:b> 1 ." * 2049, 413)
        check("[] <x:b> 1 ." * 256)
        check("[] <x:b> 1 ." * 257, 413)
    after = snapshot(state)
    assert after == before, [k for k in before.keys() | after.keys() if before.get(k) != after.get(k)]
    with closing(sqlite3.connect(project_db(state))) as db:
        db.execute("DROP TRIGGER schema_versions_no_update")
        db.execute("UPDATE schema_versions SET digest='wrong'")
        db.commit()
    with host(state) as origin:
        signed_post(origin, signer, DRY, payload, 409)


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
    print(args.host, "schema dry run passed")
