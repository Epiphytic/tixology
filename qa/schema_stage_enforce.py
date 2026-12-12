"""Check signed, paged publication under an enforcing pin."""
import argparse
import sqlite3
from contextlib import closing
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory

from schema_activation import ACT, BRANCH, KEY, OPERATOR, PREVIEW, PUBLISH, START, build_signer, native, signed_post, worker
from schema_registry import RESEARCH
from rdf_revision_index import ROUTE, manifest, pack, project_db, validate


def upload(post, source, data, version=0, policy="trust_import"):
    parts = pack(data.splitlines(keepends=True))
    stage = post(ROUTE, {"destination": BRANCH, "source": source, "expected_version": version,
                         "manifest": manifest(parts), "policy": policy})["id"]
    path = f"{ROUTE}/{stage}"
    for i, part in enumerate(parts):
        post(f"{path}/parts/{i}", part)
    return path + "/commit"


def setup(post):
    post("/bootstrap", {"recipient": OPERATOR}, 201)
    key = {**KEY, "name": "research"}
    post(PUBLISH, {**key, "turtle": RESEARCH})
    post(PREVIEW, {**START, **key})
    return {**key, "branch": BRANCH, "mode": "enforce", "expected_generation": 0,
            "preview": START["id"], "id": "first", "writes": True}


def exercise(host, state, signer):
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        pin = setup(post)
        post(ACT, pin)
        data = b"".join(f"<urn:s{i}> <urn:p> <urn:o> .\n".encode() for i in range(65))
        commit = upload(post, "ok", data)
        validate(post, commit)
        post(ACT, {**pin, "expected_generation": 1, "id": "two"})
        post(commit, {}, 409)
        advance = commit.replace("/commit", "/advance")
        assert not post(advance, {})["validated"]
        post(commit, {}, 409)
        post(ACT, {**pin, "expected_generation": 2, "id": "three"})
        assert not post(advance, {})["validated"]
        assert post(advance, {})["validated"]
        assert post(commit, {})["version"] == 1
        bad = b"<urn:x> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:research:Claim> .\n"
        for graph, policy in [(data + data, "trust_import"), (bad, "trust_tixology")]:
            route = upload(post, "ok", graph, 1, policy)
            validate(post, route)
            assert post(route, {})["version"] == 1
        reject = upload(post, "reject", bad + data)
        validate(post, reject)
        for _ in range(2):
            post(reject, {}, 422)
            assert post(reject.replace("/commit", "/advance"), {})["validated"]
        rows = b"".join(f"<urn:s> <urn:p> <urn:o{i}> .\n".encode() for i in range(1024))
        route = upload(post, "rows", rows * 2)
        validate(post, route)
        post(route, {})
        validate(post, upload(post, "over", rows + b"<urn:s> <urn:p> <urn:z> .\n"), error=413)
        # One seven-byte subject, 64 bare predicates and quoted literals.
        exact = b"".join(f'<urn:s> <urn:p> "{i:02d}{"x" * (4087 - (7 if i == 0 else 0))}" .\n'.encode()
                         for i in range(64))
        route = upload(post, "bytes", exact)
        validate(post, route)
        post(route, {})
        validate(post, upload(post, "large", exact.replace(b'x"', b'xx"', 1)), error=413)
        route = upload(post, "digest", data)
        validate(post, route)
    with closing(sqlite3.connect(project_db(state))) as db:
        db.execute("DROP TRIGGER schema_versions_no_update")
        db.execute("UPDATE schema_versions SET digest='wrong'")
        db.commit()
    with host(state) as origin:
        signed_post(origin, signer, route, {}, 422)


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
    print(args.host, "staged schema enforcement passed")
