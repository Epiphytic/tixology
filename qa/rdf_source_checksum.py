"""Check committed RDF source proofs through signed local host requests."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from hashlib import sha256
import json
import os
import shutil
from pathlib import Path
import sqlite3
from statistics import median
import struct
import subprocess
import tempfile
from threading import Lock

from rdf_revision_index import (
    DESTINATION, OPERATOR, PROJECT, ROUTE, SECRET, authorize, build_signer, manifest, pack,
    project_db, schema_version, signed_post, validate,
)
from run import native, worker

CHECK = ROUTE + "/checksum"
PART = CHECK + "/part"
BACKFILL = CHECK + "/backfill"
PROFILE = "tix-rdf-committed-parts-v1"
ORIGINAL = b"<urn:s> <urn:p> <urn:o> .\n"
CHANGED = b"<urn:s> <urn:p> <urn:new> .\n"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
LOCAL_ORIGIN = "https://geas-qualification.invalid"


class LocalDispatch:
    """Send signed requests through production handlers without a listener."""

    def __init__(self, directory, target, workerd=None):
        self.directory = directory
        self.target = target
        self.workerd = workerd
        self.lock = Lock()
        directory.mkdir(parents=True, exist_ok=True)
        if workerd:
            for filename in ("geas-workerd.capnp", "geas-workerd.mjs"):
                shutil.copyfile(FIXTURES / filename, directory / filename)
            for filename in ("index.js", "index_bg.wasm"):
                shutil.copyfile(target / filename, directory / filename)
            (directory / "geas-storage").mkdir(exist_ok=True)

    def post(self, signer, route, payload, *, status=200, samples=None, secret=SECRET,
             discard_receipt=False):
        vector = self.vector(signer, route, payload, secret)
        with self.lock:
            [receipt] = self.dispatch([vector])
        statuses = (status,) if isinstance(status, int) else status
        assert receipt["status"] in statuses, (route, receipt["status"], receipt["body"][:300])
        if samples is not None:
            samples.append(receipt["elapsed_ms"])
        return None if discard_receipt else json.loads(receipt["body"])

    def parallel_backfills(self, signer, selector):
        vectors = [self.vector(signer, BACKFILL, selector, SECRET) for _ in range(2)]
        with self.lock:
            results = self.dispatch(vectors, parallel=True)
        assert len(results) == 2 and all(row["status"] == 200 for row in results), results
        return [json.loads(row["body"]) for row in results]

    @staticmethod
    def vector(signer, route, payload, secret):
        path = PROJECT + route
        body = json.dumps(payload) if isinstance(payload, dict) else payload.decode()
        return {"label": route, "target": path, "body": body,
                "authorization": authorize(signer, LOCAL_ORIGIN, "POST", path, body.encode(), secret)}

    def dispatch(self, vectors, *, parallel=False):
        transcript = {"origin": LOCAL_ORIGIN, "operator": OPERATOR, "requests": vectors,
                      "parallel": parallel}
        # The request vectors contain only disposable fixture signatures.
        vectors = self.directory / "geas-requests.json"
        output = self.directory / "native-results.json"
        vectors.write_text(json.dumps(transcript))
        try:
            if self.workerd:
                stdout = subprocess.check_output(
                    [self.workerd, "test", "geas-workerd.capnp"], cwd=self.directory,
                    stderr=subprocess.PIPE, text=True,
                )
                return [json.loads(row.split("GEAS_RESULT ", 1)[1]) for row in stdout.splitlines()
                        if "GEAS_RESULT " in row]
            subprocess.run(
                [self.target, "geas_qualification::signed_fixture", "--ignored", "--exact"],
                env={**os.environ, "TIX_GEAS_VECTORS": str(vectors), "TIX_GEAS_RESULTS": str(output),
                     "TIX_GEAS_STATE": str(self.directory)},
                stdout=subprocess.DEVNULL, check=True,
            )
            return json.loads(output.read_text())
        finally:
            vectors.unlink(missing_ok=True)
            output.unlink(missing_ok=True)


def post_to(origin, signer, route, payload, **kw):
    if isinstance(origin, LocalDispatch):
        return origin.post(signer, route, payload, **kw)
    return signed_post(origin, signer, route, payload, **kw)



def binding(source, **selector):
    return {"destination": DESTINATION, "source": source, **selector}


def expected(source, version, parts):
    digests = [sha256(part).digest() for part in parts]
    commitment = sha256(b"TIXRDFCP1" + struct.pack(">I", len(digests)) + b"".join(digests))
    return {**binding(source, version=version), "profile": PROFILE, "state": "verified",
            "sha256": commitment.hexdigest(), "parts": [digest.hex() for digest in digests]}


def direct(post, source, document):
    return post("/imports", {
        **binding(source), "format": "turtle", "content": document.decode(),
        "policy": "trust_import",
    })


def begin(post, source, revision, parts, operation):
    return ROUTE + "/" + post(ROUTE, {
        **binding(source), "expected_version": revision, "manifest": manifest(parts),
        "policy": "trust_import", "operation": operation,
    })["id"]


def publish(post, source, revision, parts, operation):
    stage = begin(post, source, revision, parts, operation)
    for number, part in enumerate(parts):
        post(f"{stage}/parts/{number}", part)
    validate(post, stage + "/commit")
    return post(stage + "/commit", {})


def submit_staged_proposal(post, signer, source):
    secret = f"{2:064x}"
    reader = subprocess.check_output(
        [signer, "pubkey"],
        env={**os.environ, "TIXOLOGY_SECRET_KEY": secret}, text=True,
    ).strip()
    post("/grants", {
        "id": "staged-proof-suggest", "parent_id": "root-spec", "recipient": reader,
        "branch": DESTINATION, "actions": ["read", "suggest"], "delegable": False,
    }, status=201)

    def propose(route, payload, **kwargs):
        return post(route, payload, secret=secret, **kwargs)

    stage = ROUTE + "/" + propose(ROUTE, {
        **binding(source), "expected_version": 0, "manifest": manifest([CHANGED]),
        "mode": "proposal",
    })["id"]
    propose(stage + "/parts/0", CHANGED)
    validate(propose, stage + "/commit")
    return propose(stage + "/commit", {})["result"]["proposal"]


def exercise(open_host, state, signer):
    with open_host(state) as origin:
        def post(route, payload, **kw):
            return post_to(origin, signer, route, payload, **kw)

        post("/bootstrap", {"recipient": OPERATOR}, status=201)
        staged_proposal = submit_staged_proposal(post, signer, "staged-approved")
        post(CHECK, binding("staged-approved"), status=404)
        post(f"/proposals/{staged_proposal}/approve", {})
        assert post(CHECK, binding("staged-approved")) == expected("staged-approved", 1, [CHANGED])
        assert post(PART, binding("staged-approved", version=1, part=0))["turtle"] == CHANGED.decode()
        direct(post, "race", ORIGINAL)
        assert post(CHECK, binding("race")) == expected("race", 1, [ORIGINAL])

        contender = begin(post, "race", 1, [CHANGED], "contender")
        winner = begin(post, "race", 1, [CHANGED], "winner")
        assert post(CHECK, binding("race")) == expected("race", 1, [ORIGINAL])
        for stage in [contender, winner]:
            post(stage + "/parts/0", CHANGED)
            validate(post, stage + "/commit")
        post(winner + "/commit", {}, discard_receipt=True)
        receipt = post(winner + "/commit", {})
        assert receipt["version"] == 2
        post(contender + "/commit", {}, status=409)
        assert post(CHECK, binding("race")) == expected("race", 2, [CHANGED])
        post(CHECK, binding("race", version=1), status=404)

        reader_secret = f"{2:064x}"
        reader = subprocess.check_output(
            [signer, "pubkey"],
            env={**os.environ, "TIXOLOGY_SECRET_KEY": reader_secret}, text=True,
        ).strip()
        post("/grants", {
            "id": "checksum-scope", "parent_id": "root-spec", "recipient": reader,
            "branch": DESTINATION, "actions": ["read"], "delegable": False,
        }, status=201)
        denied = post(CHECK, binding("race"), secret=reader_secret, status=404)
        assert post(CHECK, binding("absent"), secret=reader_secret, status=404) == denied
        assert post(PART, binding("race", version=2, part=0),
                    secret=reader_secret, status=404) == denied

        post("/grants", {
            "id": "checksum-suggest", "parent_id": "root-spec", "recipient": reader,
            "branch": DESTINATION, "actions": ["read", "suggest"], "delegable": False,
        }, status=201)
        proposal = post("/proposals", {
            "kind": "ontology_edit",
            "edits": [{**binding("race"), "expected_version": 2, "content": ORIGINAL.decode()}],
        }, status=201, secret=reader_secret)
        post(f'/proposals/{proposal["id"]}/approve', {})
        assert post(CHECK, binding("race")) == expected("race", 3, [ORIGINAL])
        assert post(CHECK, binding("race", version=2)) == expected("race", 2, [CHANGED])
        assert post(PART, binding("race", version=2, part=0))["turtle"] == CHANGED.decode()

        parts = pack([
            f'<urn:s:{index:05}> <urn:p> "{("x" * 190)}" .\n'.encode()
            for index in range(8192)
        ])
        assert len(parts) > 32
        publish(post, "large", 0, parts, "measure")
        proof = expected("large", 1, parts)
        samples = []
        for _ in range(12):
            assert post(CHECK, binding("large"), samples=samples) == proof
        print(json.dumps({
            "payload_bytes": sum(map(len, parts)),
            "lookup_payload_bytes": 0,
            "lookup_body_bytes": len(json.dumps(proof, separators=(",", ":")).encode()),
            "parts": len(parts), "median_ms": round(median(samples), 2),
            "digest": proof["sha256"],
        }), flush=True)
        return proof


def check_prepared(open_host, state, signer):
    with open_host(state) as origin:
        post_to(origin, signer, "/bootstrap", {"recipient": OPERATOR}, status=201)
        direct(lambda route, payload: post_to(origin, signer, route, payload), "prepared", ORIGINAL)
    path = project_db(state)
    with sqlite3.connect(path) as db:
        totals = db.execute("SELECT sum(bytes),sum(assertions) FROM rdf_index_revisions").fetchone()
        db.execute(
            "INSERT INTO rdf_index_revisions(id,destination,source,bytes,assertions) "
            "VALUES('quota-test',?,'quota',?,?)",
            (DESTINATION, 128 * 1024 * 1024 - totals[0], 256 * 1024 - totals[1]),
        )

    parts = pack([f"<urn:s:{i:03}> <urn:p> <urn:o> .\n".encode() for i in range(300)])
    with open_host(state) as origin:
        def post(route, payload, **kw):
            return post_to(origin, signer, route, payload, **kw)

        stage = begin(post, "prepared", 1, parts, "prepared-revision")
        post(stage + "/parts/0", parts[0])
        post(stage + "/commit", {}, status=409)
        assert post(CHECK, binding("prepared")) == expected("prepared", 1, [ORIGINAL])
        post(stage + "/parts/1", parts[1])
        validate(post, stage + "/commit")
        assert post(stage + "/commit", {})["version"] == 2
        assert post(CHECK, binding("prepared")) == expected("prepared", 2, parts)
        for number, part in enumerate(parts):
            assert post(PART, binding("prepared", version=2, part=number))["turtle"].encode() == part
    with sqlite3.connect(path) as db:
        assert db.execute(
            "SELECT count(*) FROM rdf_publications WHERE source='prepared' AND payload_stage IS NOT NULL"
        ).fetchone() == (1,)
    print("partial transfer and quota-forced prepared payload passed", flush=True)


def check_upgrade(open_old, open_host, state, signer, previous_schema, installed_schema):
    with open_old(state) as origin:
        def post(route, payload, **kw):
            return post_to(origin, signer, route, payload, **kw)

        post("/bootstrap", {"recipient": OPERATOR}, status=201)
        direct(post, "previous-direct", ORIGINAL)
        parts = pack([f"<urn:s:{i:03}> <urn:p> <urn:o> .\n".encode() for i in range(300)])
        assert len(parts) == 2
        publish(post, "previous-indexed", 0, parts, "previous")
        post(CHECK, binding("previous-direct"), status=404)
        legacy_proposal = (submit_staged_proposal(post, signer, "previous-pending")
                           if previous_schema >= 56 else None)
    path = project_db(state)
    with sqlite3.connect(path) as db:
        assert schema_version(db) == previous_schema
        # A stopped schema-55 database retains archives created by schema 44.
        db.execute(
            "INSERT INTO rdf_publications(destination,source,version,bytes,parts,links,published_at) "
            "VALUES(?,'previous-archive',1,?,2,'[]',0)", (DESTINATION, sum(map(len, parts))),
        )
        db.executemany(
            "INSERT INTO rdf_publication_parts VALUES(?,'previous-archive',1,?,?)",
            [(DESTINATION, part, data.decode()) for part, data in enumerate(parts)],
        )

    with open_host(state) as origin:
        def post(route, payload, **kw):
            return post_to(origin, signer, route, payload, **kw)

        for source, source_parts in [
            ("previous-direct", [ORIGINAL]), ("previous-archive", parts), ("previous-indexed", parts),
        ]:
            fixed = binding(source, version=1)
            pending = {**fixed, "profile": PROFILE, "state": "unverified"}
            assert post(CHECK, fixed) == pending
            # Archive and indexed cursors advance one part at a time. Concurrent
            # fresh signed calls must not double-apply a cursor update.
            if isinstance(origin, LocalDispatch):
                replies = origin.parallel_backfills(signer, fixed)
            else:
                with ThreadPoolExecutor(2) as pool:
                    replies = list(pool.map(lambda _: post(BACKFILL, fixed), range(2)))
            verified = expected(source, 1, source_parts)
            assert all(reply in (pending, verified) for reply in replies)
            assert post(CHECK, fixed) == verified
            for number, part in enumerate(source_parts):
                actual = post(PART, {**fixed, "part": number})
                assert actual["turtle"].encode() == part and actual["version"] == 1
        if legacy_proposal:
            post(f"/proposals/{legacy_proposal}/approve", {})
            fixed = binding("previous-pending", version=1)
            assert post(CHECK, fixed)["state"] == "unverified"
            assert post(BACKFILL, fixed) == expected("previous-pending", 1, [CHANGED])
        direct(post, "previous-direct", CHANGED)
        assert post(CHECK, binding("previous-direct")) == expected("previous-direct", 2, [CHANGED])
        post(BACKFILL, binding("previous-direct", version=1), status=404)
    with sqlite3.connect(path) as db:
        assert schema_version(db) == installed_schema
    print(f"schema {previous_schema}→{installed_schema} direct, indexed, and retained archive upgrade passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd", "both"))
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--previous-native", type=Path)
    parser.add_argument("--previous-worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    parser.add_argument("--native-router", type=Path, help="native signed-fixture Rust test executable")
    parser.add_argument("--previous-native-router", type=Path)
    parser.add_argument("--workerd-bin", type=Path, help="workerd executable for in-process tests")
    parser.add_argument("--worker-build", type=Path, help="directory with built index.js and index_bg.wasm")
    parser.add_argument("--previous-worker-build", type=Path)
    parser.add_argument("--previous-schema", type=int, default=56)
    parser.add_argument("--installed-schema", type=int, default=57)
    args = parser.parse_args()
    signer = args.signer or build_signer()
    proof = None
    with tempfile.TemporaryDirectory(prefix="tix-source-proof-") as state:
        for name, previous, current in (
            ("native", args.previous_native_router or args.previous_native, args.native_router or args.native),
            ("workerd", args.previous_worker_build or args.previous_worker_config, args.worker_build or args.worker_config),
        ):
            if args.host not in (name, "both"):
                continue

            def opened(state, path=current):
                if name == "native":
                    if args.native_router:
                        return nullcontext(LocalDispatch(state, path.resolve()))
                    return native(state, executable=path)
                if args.workerd_bin:
                    return nullcontext(LocalDispatch(state, path.resolve(), args.workerd_bin.resolve()))
                return worker(state, config=path)

            fresh = exercise(opened, Path(state) / name, signer)
            if proof is not None:
                assert fresh == proof, (name, fresh, proof)
            proof = fresh
            check_prepared(opened, Path(state) / (name + "-prepared"), signer)
            if previous:
                check_upgrade(lambda state: opened(state, previous), opened,
                              Path(state) / (name + "-upgrade"), signer, args.previous_schema, args.installed_schema)


if __name__ == "__main__":
    main()
