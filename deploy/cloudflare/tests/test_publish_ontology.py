import importlib.util
import hashlib
import json
from pathlib import Path
import struct
from types import SimpleNamespace
import subprocess
import unittest
from unittest.mock import patch

from rdflib import BNode, Graph, Literal, URIRef
from rdflib.compare import isomorphic

SCRIPT = Path(__file__).resolve().parents[1] / "publish_ontology.py"
spec = importlib.util.spec_from_file_location("publication", SCRIPT)
publication = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publication)

GRAPH = b"<urn:s> <urn:p> [ <urn:q> 1 ] ."
SAME = b"_:b <urn:q> 1 . <urn:s> <urn:p> _:b ."
OTHER = b"<urn:s> <urn:p> 22 ."


class Publication(unittest.TestCase):
    def run_publication(self, before, after, immutable=False):
        reads = iter([before, after])
        writes = []
        def export():
            return next(reads)
        def upload():
            writes.append(True)
        result = publication.reconcile(GRAPH, export, upload, immutable)
        return result, writes

    def test_equivalent_replay_skips_upload(self):
        self.assertEqual(self.run_publication(SAME, None), ("verified", []))

    def test_success_requires_independent_equivalent_readback(self):
        self.assertEqual(self.run_publication(OTHER, SAME), ("published", [True]))
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.run_publication(OTHER, OTHER)

    def test_first_publish_and_immutable_history_conflict(self):
        self.assertEqual(self.run_publication(None, SAME, True), ("published", [True]))
        with self.assertRaisesRegex(ValueError, "immutable"):
            self.run_publication(OTHER, SAME, True)

    def test_publication_is_resumable_per_merge_even_if_git_reverts_a_graph(self):
        revision = "a" * 40
        args = SimpleNamespace(repo=Path("."), revision=revision, tix="tix", project="p",
                               origin="https://dev.example", profile=None)
        records = {}
        uploads = []
        def invoke(cmd, **kwargs):
            if "import" in cmd:
                uploads.append(cmd)
                records[cmd[cmd.index("import") + 3]] = SAME
                return subprocess.CompletedProcess(cmd, 0)
            exported = records.get(json.loads(kwargs["input"])["source"])
            return subprocess.CompletedProcess(cmd, 0 if exported else 1, exported or b"",
                                             b'HTTP 404\n{"error":"graph not found"}')
        with patch.object(publication, "require_current_main"), \
             patch.object(publication, "git", return_value=revision), \
             patch.object(publication.subprocess, "check_output", return_value=GRAPH), \
             patch.object(publication, "history_fit", return_value=lambda source, raw: True), \
             patch.object(publication.subprocess, "run", side_effect=invoke), patch("builtins.print"):
            publication.publish(args)
        self.assertEqual(len(uploads), 3)
        for cmd in uploads:
            self.assertIn("--operation", cmd)
            self.assertEqual(cmd[cmd.index("--operation") + 1], revision)

    def test_stale_merge_refused(self):
        with patch.object(publication, "git", return_value="f" * 40 + "\trefs/heads/main"):
            with self.assertRaisesRegex(ValueError, "main"):
                publication.require_current_main(Path("."), "a" * 40)


class HistoryPublication(unittest.TestCase):
    source = "history-aaaaaaaaaaaa"

    def setUp(self):
        self.records = {}
        self.writes = []

    def upload(self, source, raw):
        if source in self.records:
            raise AssertionError("immutable record received a second write")
        self.records[source] = raw
        self.writes.append(source)

    def publish(self, raw, upload=None, ceiling=2):
        def fits(source, data):
            return len(publication.history_graph(data)) <= ceiling

        return publication.publish_history(raw, self.source, self.records.get,
                                           upload or self.upload, fits)

    def read(self):
        return publication.read_history(self.source, self.records.get)

    def test_large_blank_component_and_repeated_components_round_trip(self):
        raw = b'''@prefix t: <urn:test:> .
            _:hub t:a _:leaf ; t:b _:leaf ; t:c t:real .
            _:leaf t:d t:other .
            [] t:repeated "same" .
            [] t:repeated "same" .
            <urn:tixology:repository-history:v1:blank:0:b0> t:iri "keep" .
            t:real t:typed "001"^^<http://www.w3.org/2001/XMLSchema#integer> .'''
        self.publish(raw, ceiling=5)
        exported = self.read()
        graph = Graph().parse(data=exported, format="turtle")
        self.assertTrue(isomorphic(graph, Graph().parse(data=raw, format="turtle")))
        self.assertEqual(len(set(graph.subjects(URIRef("urn:test:repeated"), Literal("same")))), 2)
        self.assertTrue(all(isinstance(node, BNode) for node in graph.subjects(URIRef("urn:test:a"))))
        self.assertIn(b'"001"', exported)
        self.assertNotIn(self.source, self.records)

    def test_oversized_blank_component_fails_before_writes(self):
        raw = b"_:hub <urn:p> <urn:a>, <urn:b>, <urn:c> ."
        with self.assertRaisesRegex(ValueError, "component.*limit"):
            self.publish(raw)
        self.assertEqual(self.records, {})

    def test_identical_shards_preserve_blank_component_multiplicity(self):
        raw = b"[] <urn:p> <urn:a> .\n" * 4
        self.publish(raw, ceiling=1)
        self.assertEqual(len(self.writes), 2)
        self.assertEqual(len(Graph().parse(data=self.read(), format="turtle")), 4)

    def test_ambiguous_legacy_and_manifest_is_an_error(self):
        raw = b"<urn:s> <urn:p> <urn:a>, <urn:b>, <urn:c> ."
        self.publish(raw)
        self.records[self.source] = raw
        with self.assertRaisesRegex(ValueError, "both direct and manifest"):
            self.read()

    def test_manifest_is_last_and_retry_recovers_an_unacknowledged_write(self):
        raw = b"\n".join(f"<urn:s:{n}> <urn:p> <urn:o> .".encode() for n in range(9))

        def interrupt(source, data):
            self.upload(source, data)
            raise subprocess.CalledProcessError(3, "tix")

        # The first committed chunk remains recoverable, but a failed later
        # chunk stops publication before the manifest is visible.
        def fail_next(source, data):
            if self.writes:
                raise subprocess.CalledProcessError(3, "tix")
            interrupt(source, data)

        with self.assertRaises(subprocess.CalledProcessError):
            self.publish(raw, fail_next, ceiling=5)
        self.assertEqual(len(self.writes), 1)
        self.assertIsNone(self.read())
        self.publish(raw, ceiling=5)
        self.assertEqual(len(self.writes), len(set(self.writes)))
        self.assertTrue(isomorphic(Graph().parse(data=self.read(), format="turtle"),
                                   Graph().parse(data=raw, format="turtle")))
        count = len(self.writes)
        self.publish(raw, ceiling=5)
        self.assertEqual(len(self.writes), count)
        corrupt = self.writes[0]
        self.records[corrupt] = OTHER
        with self.assertRaises(ValueError):
            self.read()
        del self.records[corrupt]
        with self.assertRaises(ValueError):
            self.read()

    def test_direct_snapshot_keeps_its_binding_and_rejects_divergence(self):
        self.publish(GRAPH)
        self.assertEqual(self.writes, [self.source])
        self.assertEqual(self.read(), GRAPH)
        with self.assertRaisesRegex(ValueError, "immutable"):
            self.publish(OTHER)
        self.assertEqual(self.read(), GRAPH)

    def test_absolute_base_with_relative_prefix_preserves_history_iris(self):
        raw = b'''BASE <https://github.example/repo/>
            PREFIX c: <commit/>
            c:one <urn:p> c:two, c:three, c:four .'''
        self.publish(raw)
        graph = Graph().parse(data=self.read(), format="turtle")
        self.assertEqual(set(graph.objects(URIRef("https://github.example/repo/commit/one"), URIRef("urn:p"))),
                         {URIRef(f"https://github.example/repo/commit/{name}") for name in ("two", "three", "four")})

    def test_impossible_publication_has_no_writes(self):
        with self.assertRaisesRegex(ValueError, "limit|fit"):
            self.publish(GRAPH, ceiling=0)
        self.assertEqual(self.records, {})

    def test_preflight_uses_all_advertised_wire_limits(self):
        raw = GRAPH
        manifest = (b"TIXRDF11" + struct.pack(">II", 0, 2)
                    + struct.pack(">II", 80, 3) + bytes(32)
                    + struct.pack(">II", 70, 2) + bytes(32))
        preflight = json.dumps({"raw_sha256": hashlib.sha256(raw).hexdigest(), "manifest": manifest.hex()})
        limits = {"protocol": "rdf-stage-v1", "max_parts": 2, "max_bytes": 150,
                  "max_statements": 5, "max_part_bytes": 80,
                  "manifest_wire": {"max_begin_body_bytes": 65536}}

        def fit(**overrides):
            caps = json.dumps({**limits, **overrides}).encode()
            with patch.object(publication.subprocess, "check_output", return_value=caps), \
                 patch.object(publication.subprocess, "run", return_value=subprocess.CompletedProcess(
                     [], 0, preflight.encode(), b"")):
                return publication.history_fit(["tix"], "a" * 40)(self.source, raw)

        self.assertTrue(fit())
        for key, value in (("max_parts", 1), ("max_bytes", 149), ("max_statements", 4), ("max_part_bytes", 79),
                           ("manifest_wire", {"max_begin_body_bytes": 128})):
            with self.subTest(limit=key):
                self.assertFalse(fit(**{key: value}))

    def test_cli_local_blank_limit_can_trigger_sharding(self):
        caps = {"protocol": "rdf-stage-v1", "max_parts": 64, "max_bytes": 2097152,
                "max_statements": 8192, "max_part_bytes": 49152,
                "manifest_wire": {"max_begin_body_bytes": 65536}}
        with patch.object(publication.subprocess, "check_output", return_value=json.dumps(caps)), \
             patch.object(publication.subprocess, "run", return_value=subprocess.CompletedProcess(
                 [], 2, b"", b"trace dropped 1 event(s)\ntix: Turtle document exceeds 256 distinct blank nodes\n")):
            self.assertFalse(publication.history_fit(["tix"], "a" * 40)(self.source, GRAPH))

    def test_sharded_history_keeps_bare_numeric_lexical_form(self):
        numeral = b"9" * 5000
        raw = b"<urn:s> <urn:p> +01, -0.00, 1e+02, " + numeral + b" ."
        self.publish(raw)
        result = self.read()
        for lexeme in (b"+01", b"-0.00", b"1e+02", numeral):
            self.assertIn(b'"' + lexeme + b'"^^', result)

    def test_sharded_history_keeps_whitespace_in_typed_literal(self):
        raw = b'<urn:s> <urn:p> " a  b "^^<http://www.w3.org/2001/XMLSchema#token>, <urn:a>, <urn:b> .'
        self.publish(raw)
        self.assertIn(b'" a  b "^^<http://www.w3.org/2001/XMLSchema#token>', self.read())
