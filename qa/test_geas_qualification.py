"""Check the public Geas fixture and its evidence contract."""

from dataclasses import replace
import json
import os
from pathlib import Path
import tempfile
import unittest

from rdflib import Literal, URIRef
from rdflib.compare import isomorphic
from rdflib.namespace import PROV

from geas_fixture import GEAS, build, read_graph, sha256, verify_evidence, verify_pin
from geas_qualification import MAX_BODY, SKIPPED, cases


class GeasQualification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix="tix-geas-test-")
        cls.addClassCleanup(cls.directory.cleanup)
        cls.fixture = build(Path(os.environ["GEAS_CHECKOUT"]), Path(cls.directory.name))

    def test_cli_export_matches_the_pin(self):
        verify_pin(self.fixture)

    def test_compact_turtle_replays_the_same_source(self):
        requests = cases(self.fixture.turtle.decode(), "disposable", 1)
        for index, request in enumerate(requests):
            if request["label"] == "geas-replay-compact":
                break
        else:
            self.fail("missing signed compact replay")
        payload = json.loads(request["body"])
        self.assertEqual(payload["source"], "fluoridation-000")
        self.assertEqual(request["expected"], SKIPPED)
        self.assertLess(len(request["body"].encode()), MAX_BODY)
        self.assertNotEqual(payload["content"].encode(), self.fixture.turtle)
        self.assertTrue(isomorphic(read_graph(payload["content"]), read_graph(self.fixture.turtle)))
        self.assertEqual(requests[index + 1]["label"], "geas-export-first")

    def test_both_positions_resolve_to_exact_passages_in_distinct_versions(self):
        evidence = verify_evidence(read_graph(self.fixture.turtle), self.fixture)
        self.assertEqual({item["stance"] for item in evidence}, {"asserts", "questions"})
        self.assertEqual(len(evidence), 3)
        self.assertEqual(len({item["version"] for item in evidence}), 2)
        self.assertEqual(len({item["exact_sha256"] for item in evidence}), 3)

    def test_a_missing_source_version_link_cannot_verify(self):
        graph = read_graph(self.fixture.turtle)
        graph.remove((None, PROV.wasDerivedFrom, None))
        with self.assertRaisesRegex(ValueError, "source version"):
            verify_evidence(graph, self.fixture)

    def test_an_altered_selector_cannot_verify(self):
        graph = read_graph(self.fixture.turtle)
        for anchor in list(graph.subjects(GEAS.exactQuote, None)):
            graph.set((anchor, GEAS.exactQuote, Literal("altered fixture quote")))
        with self.assertRaisesRegex(ValueError, "selector"):
            verify_evidence(graph, self.fixture)

    def test_a_unique_quote_from_the_same_source_must_match_the_record(self):
        graph = read_graph(self.fixture.turtle)
        evidence = next(item for item in verify_evidence(graph, self.fixture) if item["stance"] == "asserts")
        text = (self.fixture.checkout / evidence["path"]).read_text(encoding="utf-8")
        substitute = text.splitlines()[0]
        self.assertNotEqual(sha256(substitute.encode()), evidence["exact_sha256"])
        self.assertEqual(text.count(substitute), 1)
        graph.set((URIRef(evidence["evidence"]), GEAS.exactQuote, Literal(substitute)))
        with self.assertRaisesRegex(ValueError, "selector or digest differs from the immutable evidence record"):
            verify_evidence(graph, self.fixture)

    def test_overlapping_quote_matches_are_ambiguous(self):
        graph = read_graph(self.fixture.turtle)
        evidence = next(item for item in verify_evidence(graph, self.fixture) if item["stance"] == "asserts")
        anchor = URIRef(evidence["evidence"])
        source = graph.value(anchor, PROV.wasDerivedFrom)
        graph.set((source, GEAS.sha256, Literal(sha256(b"aaa"))))
        graph.set((anchor, GEAS.exactQuote, Literal("aa")))
        with tempfile.TemporaryDirectory() as directory:
            checkout = Path(directory)
            path = checkout / evidence["path"]
            path.parent.mkdir(parents=True)
            path.write_bytes(b"aaa")
            with self.assertRaisesRegex(ValueError, "selector does not resolve uniquely"):
                verify_evidence(graph, replace(self.fixture, checkout=checkout))


if __name__ == "__main__":
    unittest.main()
