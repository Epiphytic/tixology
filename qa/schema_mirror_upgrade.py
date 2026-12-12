"""Replay a signed upgrade with two mirror-fixture binaries or Worker configs.

Use native or workerd, then the pre-capture (2759ef15) and current paths.
"""

import argparse
from functools import partial
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from rdf_mirror_delivery import (
    MIRROR,
    OPERATOR,
    RECEIPT,
    SCOPE,
    binding,
    build_signer,
    checkpoints,
    eventually,
    fixture_host,
    github_fixture,
    project_db,
    signed_post,
    write,
)
from schema_registry import COMPANY, RESEARCH, PUBLISH


def exercise(host, previous, current):
    def options(path):
        return SimpleNamespace(host=host, native=path.resolve(), worker_config=path.resolve())

    with TemporaryDirectory() as folder, github_fixture(False) as (gh, url):
        root = Path(folder)
        state = root / "db"
        os.environ.update(
            CLOUDFLARE_CF_FETCH_ENABLED="false",
            CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"),
            WRANGLER_LOG_PATH=str(root / "logs"),
        )
        signer = build_signer()
        gh.release_response.set()
        request = {"scope": SCOPE, "name": "example", "version": "one", "turtle": COMPANY}
        with fixture_host(options(previous), url) as start, start(state) as origin:
            post = partial(signed_post, origin, signer)
            post("/bootstrap", {"recipient": OPERATOR}, 201)
            post(PUBLISH, request)
            write(post, "baseline")
            post(MIRROR + "/bind", binding(OPERATOR))
            db = project_db(state)
            initial = eventually(lambda: checkpoints(db), lambda rows: rows and rows[0][0] == 0, 40)
            assert len(gh.commits) == 1
            assert len(gh.files) == 2
        with fixture_host(options(current), url) as start, start(state) as origin:
            post = partial(signed_post, origin, signer)
            assert checkpoints(db) == initial
            post(PUBLISH, request)
            assert post(MIRROR + "/pending", {"scope": SCOPE})["last_sequence"] == 0
            req = {**request, "version": "two", "turtle": RESEARCH}
            receipt = post(PUBLISH, req)
            assert post(PUBLISH, req) == receipt
            assert (
                post(MIRROR + "/pending", {"scope": SCOPE})["last_sequence"] == 1
            ), "missing publication"
            final = eventually(lambda: checkpoints(db), lambda rows: rows and rows[0][0] == 1, 40)
            assert len(gh.commits) == 2
            (head, parent, msg), files = gh.commits[-1]
            assert parent == initial[0][1] and head == final[0][1]
            source = '\x1fschema:["example","two"]'
            data = RESEARCH.encode()
            identity = json.dumps([SCOPE, source], separators=(",", ":")).encode()
            path = f"tixology/sources/{sha256(identity).hexdigest()}.ttl"
            assert files[path] == data and len(files) == 3
            committed = json.loads(files[RECEIPT])
            assert committed["revisions"] == [
                dict(
                    destination=SCOPE,
                    source=source,
                    operation="upsert",
                    version=1,
                    sha256=sha256(data).hexdigest(),
                    path=path,
                )
            ]
            assert gh.mutations == 2
            print(
                host,
                "upgraded active binding delivered exact Turtle, unchanged history and one new commit",
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("previous", type=Path)
    parser.add_argument("current", type=Path)
    exercise(**vars(parser.parse_args()))
