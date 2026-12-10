import hashlib
import json
from pathlib import Path
import sys
import unittest
from rdflib import Literal

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

try:
    import repository_ontology_transport as transport
except ModuleNotFoundError as error:
    if error.name != "repository_ontology_transport":
        raise
    transport = None


PROFILE = "tix-rdf-committed-parts-v1"
ROUTE = "/imports/rdf-stage/checksum"
DESTINATION = "/spec/repository/"
SOURCE = "specification"
ONE = b'<urn:s> <urn:p> "one" .\n'
TWO = b'<urn:s> <urn:q> "two" .\n'


class SourceFixture:
    def __init__(self, parts):
        self.parts = parts
        self.calls = []
        self.version = 7
        self.status = "verified"
        self.tamper = {}
        self.digests = [hashlib.sha256(part).hexdigest() for part in parts]

    def request(self, method, route, body=None):
        self.calls.append((method, route, body))
        if route == "/imports/rdf-stage" and method == "GET":
            return {"source_checksum": {
                "profile": PROFILE, "route": ROUTE, "part_route": ROUTE + "/part",
                "backfill_route": ROUTE + "/backfill", "scope": "whole-project-read",
            }}
        binding = {"destination": DESTINATION, "source": SOURCE, "version": self.version}
        if route == ROUTE:
            commitment = hashlib.sha256(b"TIXRDFCP1" + len(self.parts).to_bytes(4, "big")
                                       + b"".join(bytes.fromhex(digest) for digest in self.digests))
            return {"profile": PROFILE, "parts": self.digests, "sha256": commitment.hexdigest(),
                    "state": self.status, **binding, **self.tamper}
        part = body["part"]
        return {"part": part, "sha256": self.digests[part],
                "turtle": self.parts[part].decode(), **binding, **self.tamper}


class RepositoryOntologyTransport(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(transport, "committed source transport is not implemented")

    def test_check_reads_only_committed_metadata(self):
        fixture = SourceFixture([ONE, TWO])
        source = transport.SignedSource(fixture.request, DESTINATION, SOURCE)
        proof = source.check(7)
        self.assertEqual(proof.version, 7)
        self.assertEqual(proof.parts, tuple(fixture.digests))
        self.assertEqual(fixture.calls, [
            ("GET", "/imports/rdf-stage", None),
            ("POST", ROUTE, {"destination": DESTINATION, "source": SOURCE, "version": 7}),
        ])

    def test_pull_uses_exact_version_and_reuses_verified_cached_part(self):
        fixture = SourceFixture([ONE, TWO])
        source = transport.SignedSource(fixture.request, DESTINATION, SOURCE)
        proof = source.check()
        self.assertEqual(source.download(proof, {fixture.digests[0]: ONE}), ONE + TWO)
        self.assertEqual(fixture.calls[-1], ("POST", ROUTE + "/part", {
            "destination": DESTINATION, "source": SOURCE, "version": 7, "part": 1,
        }))
        self.assertEqual(sum(call[1].endswith("/part") for call in fixture.calls), 1)

    def test_rejects_wrong_commitment_and_unverified_revisions(self):
        fixture = SourceFixture([ONE, TWO])
        source = transport.SignedSource(fixture.request, DESTINATION, SOURCE)
        fixture.tamper = {"sha256": "0" * 64}
        with self.assertRaisesRegex(ValueError, "commitment"):
            source.check()
        fixture.tamper = {}
        fixture.status = "unverified"
        with self.assertRaisesRegex(ValueError, "unverified"):
            source.check()
        self.assertEqual(sum(call[1].endswith("/part") for call in fixture.calls), 0)

    def test_download_checks_corruption_and_parts_cannot_cross_revisions(self):
        fixture = SourceFixture([ONE])
        source = transport.SignedSource(fixture.request, DESTINATION, SOURCE)
        proof = source.check()
        fixture.tamper = {"turtle": TWO.decode()}
        with self.assertRaisesRegex(ValueError, "digest"):
            source.download(proof)
        fixture.tamper = {"version": 8}
        with self.assertRaisesRegex(ValueError, "binding"):
            source.download(proof)

    def test_history_checks_each_shard_without_redownloading_agreed_manifest(self):
        from publish_ontology import DESCRIPTOR, HISTORY, MANIFEST, manifest_source, shard_source, statement

        name = "history-" + "a" * 12
        shards = sorted([ONE, TWO])
        logical = b"".join(shards)
        digests = [hashlib.sha256(part).hexdigest() for part in shards]
        descriptor = json.dumps([name, 2, hashlib.sha256(logical).hexdigest(),
                                 [[digest, 1] for digest in digests]], separators=(",", ":"))
        manifest = statement((MANIFEST, DESCRIPTOR, Literal(descriptor)))
        peers = {manifest_source(name): SourceFixture([manifest])}
        peers.update({shard_source(digest): SourceFixture([raw]) for digest, raw in zip(digests, shards)})
        calls = []

        def request(method, route, body=None):
            calls.append((method, route, body))
            if not body:
                return next(iter(peers.values())).request(method, route)
            if body["source"] not in peers:
                raise transport.SourceNotFound(body["source"])
            peer = peers[body["source"]]
            peer.tamper = {"destination": HISTORY, "source": body["source"]}
            return peer.request(method, route, body)

        snapshot = transport.SignedHistory(request, name)
        proof = snapshot.check()
        self.assertEqual(snapshot.download(proof), logical)
        calls.clear()
        repeated = transport.SignedHistory(request, name).check(known_manifest=proof.manifest)
        self.assertEqual(proof.sha256, repeated.sha256)
        self.assertFalse(any(route.endswith("/part") for _, route, _ in calls))
        self.assertTrue(all(any(body and body["source"] == shard_source(digest)
                                for _, _, body in calls) for digest in digests))


if __name__ == "__main__":
    unittest.main()
