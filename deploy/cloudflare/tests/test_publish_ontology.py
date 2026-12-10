import importlib.util
import hashlib
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from rdflib import BNode, Graph, Literal, URIRef
from rdflib.compare import isomorphic
from rdflib.namespace import OWL

SCRIPT = Path(__file__).resolve().parents[1] / "publish_ontology.py"
spec = importlib.util.spec_from_file_location("publication", SCRIPT)
publication = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publication)
sys.path.insert(0, str(SCRIPT.parent))
from repository_ontology_transport import (
    CHECKSUM_ROUTE, PART_ROUTE, PROFILE, STAGE_ROUTE, CommittedSource, Preflight, SourceNotFound,
    committed_parts_sha,
)

GRAPH = b"<urn:s> <urn:p> [ <urn:q> 1 ] ."
OTHER = b"<urn:s> <urn:p> 22 ."


class Publication(unittest.TestCase):
    def test_mutable_drift_pins_write_and_requires_matching_readback(self):
        destination = "/spec/repository/"
        revision = "a" * 40
        publisher = publication.SignedPublication(["tix"], revision, lambda: None)
        before = CommittedSource(destination, "specification", 3, "b" * 64, ())
        after = CommittedSource(destination, "specification", 4, "c" * 64, ())
        with patch.object(publisher, "prepare", return_value=after), \
             patch("repository_ontology_transport.SignedSource.check", side_effect=[before, after]), \
             patch.object(publication.subprocess, "run") as run:
            self.assertEqual(publisher.reconcile(destination, "specification", GRAPH), "published")
            self.assertEqual(run.call_args.args[0][-4:], [
                "--operation", revision + "-3", "--expected-version", "3",
            ])
        with patch.object(publisher, "prepare", return_value=after), \
             patch("repository_ontology_transport.SignedSource.check", side_effect=[before, before]), \
             patch.object(publication.subprocess, "run"):
            with self.assertRaisesRegex(ValueError, "legacy RDF representation"):
                publisher.reconcile(destination, "specification", GRAPH)

    def test_checksum_refusal_stops_before_write(self):
        publisher = publication.SignedPublication(["tix"], "a" * 40, lambda: None)
        with patch.object(publisher, "prepare", return_value=SimpleNamespace(sha256="a" * 64)), \
             patch("repository_ontology_transport.SignedSource.check", side_effect=ValueError("unverified")), \
             patch.object(publication.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "unverified"):
                publisher.reconcile(publication.HISTORY, "history-aaaaaaaaaaaa", GRAPH)
            run.assert_not_called()

    def test_shard_only_history_change_uses_reviewed_git_and_a_new_source(self):
        with TemporaryDirectory() as directory:
            repo = Path(directory)
            def git(*args):
                return subprocess.check_output(
                    ["git", "-C", repo, "-c", "user.name=Fixture",
                     "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
                    text=True,
                ).strip()

            def commit(message):
                git("add", "docs")
                git("commit", "-qm", message)
                return git("rev-parse", "HEAD")

            git("init", "-q")
            ontology = repo / "docs/ontology"
            shards = ontology / "history"
            shards.mkdir(parents=True)
            for name in ("history", "specification", "vocabulary"):
                (ontology / f"{name}.ttl").write_bytes(GRAPH)
            monolithic = commit("monolithic")
            link = ("<urn:s> <http://www.w3.org/2002/07/owl#imports> "
                    "<https://github.com/Epiphytic/tixology/blob/main/docs/ontology/history/shard.ttl> .")
            (ontology / "history.ttl").write_text(link)
            shard = shards / "shard.ttl"
            shard.write_bytes(GRAPH)
            initial = commit("split")
            shard.write_bytes(OTHER)
            changed = commit("shard only")
            (repo / "unrelated").touch()
            git("add", "unrelated")
            git("commit", "-qm", "unrelated")
            tip = git("rev-parse", "HEAD")
            shard.unlink()  # Working state must have no effect.
            args = SimpleNamespace(repo=repo / "docs", tix="tix", project="p",
                                   origin="https://example.invalid", profile=None)

            with patch.object(publication, "require_current_main"), \
                 patch.object(publication, "publish_history", return_value="published") as publish_history, \
                 patch.object(publication.SignedPublication, "reconcile", return_value="verified"), \
                 patch("builtins.print"):
                for requested, key in ((monolithic, monolithic), (initial, initial), (tip, changed)):
                    args.revision = requested
                    publication.publish(args)
                    raw, source, *_ = publish_history.call_args.args
                    self.assertEqual(source, "history-" + key[:12])
                    if key == monolithic:
                        self.assertEqual(raw, GRAPH)
                    else:
                        expected = link.encode() + b"\n" + (OTHER if key == changed else GRAPH)
                        self.assertTrue(isomorphic(publication.history_graph(raw),
                                                   publication.history_graph(expected)))

    def test_cycles_and_repeated_imports_keep_separate_blank_nodes(self):
        family = "docs/ontology/history"
        base = "https://github.com/Epiphytic/tixology/blob/main/"
        imports = f"<urn:graph> <{OWL.imports}> "
        a = f"<{base}{family}/a.ttl>"
        b = f"<{base}{family}/b.ttl>"
        blank = '_:local <urn:label> " a  b "^^<http://www.w3.org/2001/XMLSchema#token> .'
        modules = {
            family + ".ttl": f"{imports} {b}, {a} .",
            family + "/a.ttl": f"{imports} {b} . {blank}",
            family + "/b.ttl": f"{imports} {a} . {blank}",
        }
        reads = []

        def read(path):
            reads.append(path)
            return modules[path].encode()

        first = publication.read_ontology(read, "history")
        self.assertEqual(reads, [family + ".ttl", family + "/a.ttl", family + "/b.ttl"])
        output = first.turtle()
        self.assertEqual(output, publication.read_ontology(read, "history").turtle())
        self.assertEqual(output.count(b'" a  b "^^'), 2)
        labels = set(first.graph.subjects(URIRef("urn:label")))
        self.assertEqual(len(labels), 2)
        self.assertTrue(all(isinstance(label, BNode) for label in labels))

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
        fixture = publication.SignedPublication(["tix"], "a" * 40, lambda: None)

        def prepare(destination, name, data):
            sha = publication.digest(data)
            return Preflight("", (), committed_parts_sha([sha]), sha)

        def request(method, route, body=None):
            if route == STAGE_ROUTE:
                return {"source_checksum": dict(profile=PROFILE, scope="whole-project-read",
                                                route=CHECKSUM_ROUTE, part_route=PART_ROUTE)}
            self.assertEqual(route, CHECKSUM_ROUTE, "publisher requested payload")
            raw = self.records.get(body["source"])
            if raw is None:
                raise SourceNotFound(body["source"])
            parts = [publication.digest(raw)]
            return {**body, "profile": PROFILE, "state": "verified", "version": 1,
                    "parts": parts, "sha256": committed_parts_sha(parts)}

        def write(command, *, input, **kwargs):
            (upload or self.upload)(command[4], input)

        fixture.prepare = prepare
        fixture.request = request
        fixture.fits = lambda name, data: len(publication.history_graph(data)) <= ceiling
        with patch.object(publication.subprocess, "run", side_effect=write):
            return publication.publish_history(raw, self.source, fixture)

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
        with self.assertRaisesRegex(ValueError, "immutable history shard checksum"):
            self.publish(raw, ceiling=5)
        self.assertEqual(len(self.writes), count)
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
            with patch.object(publication.SignedPublication, "request", return_value=json.loads(caps)), \
                 patch.object(publication.subprocess, "run", return_value=subprocess.CompletedProcess(
                     [], 0, preflight.encode(), b"")):
                return publication.SignedPublication(["tix"], "a" * 40, None).fits(self.source, raw)

        self.assertTrue(fit())
        for key, value in (("max_parts", 1), ("max_bytes", 149), ("max_statements", 4), ("max_part_bytes", 79),
                           ("manifest_wire", {"max_begin_body_bytes": 128})):
            with self.subTest(limit=key):
                self.assertFalse(fit(**{key: value}))

    def test_cli_local_blank_limit_can_trigger_sharding(self):
        caps = {"protocol": "rdf-stage-v1", "max_parts": 64, "max_bytes": 2097152,
                "max_statements": 8192, "max_part_bytes": 49152,
                "manifest_wire": {"max_begin_body_bytes": 65536}}
        with patch.object(publication.SignedPublication, "request", return_value=caps), \
             patch.object(publication.subprocess, "run", return_value=subprocess.CompletedProcess(
                 [], 2, b"", b"trace dropped 1 event(s)\ntix: Turtle document exceeds 256 distinct blank nodes\n")):
            self.assertFalse(publication.SignedPublication(["tix"], "a" * 40, None).fits(self.source, GRAPH))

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
