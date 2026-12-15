import importlib.util
from contextlib import contextmanager
import hashlib
from io import BytesIO
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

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
    def test_mutable_repository_graphs_fit_single_stage_statement_limit(self):
        # History can use shards. Each mutable source must fit one rdf-stage-v1 upload.
        root = SCRIPT.parents[2]
        for family in ("specification", "vocabulary"):
            with self.subTest(family=family):
                graph = publication.read_ontology(lambda path: (root / path).read_bytes(), family).graph
                self.assertLessEqual(len(graph), 8192)

    def test_mutable_drift_pins_write_and_requires_matching_readback(self):
        destination = "/spec/repository/"
        revision = "a" * 40
        publisher = publication.SignedPublication(["tix"], revision, lambda: None)
        success = subprocess.CompletedProcess(["tix"], 0, stderr=b"")
        before = CommittedSource(destination, "specification", 3, "b" * 64, ())
        after = CommittedSource(destination, "specification", 4, "c" * 64, ())
        with patch.object(publisher, "prepare", return_value=after), \
             patch("repository_ontology_transport.SignedSource.check", side_effect=[before, after]), \
             patch.object(publication.subprocess, "run", return_value=success) as run:
            self.assertEqual(publisher.reconcile(destination, "specification", GRAPH), "published")
            self.assertEqual(run.call_args.args[0][-4:], [
                "--operation", revision + "-3", "--expected-version", "3",
            ])
        with patch.object(publisher, "prepare", return_value=after), \
             patch("repository_ontology_transport.SignedSource.check", side_effect=[before, before]), \
             patch.object(publication.subprocess, "run", return_value=success):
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



class ValidationContinuation(unittest.TestCase):
    revision = "a" * 40
    checksum = "c" * 64
    destination = publication.REPOSITORY_SPEC
    diagnostic = b"tix: request outcome unknown: staged RDF validation advance limit reached\n"

    def source(self, version=3, checksum="b" * 64):
        return CommittedSource(self.destination, "specification", version, checksum, ())

    def limit(self, stderr=None, status=3):
        return subprocess.CalledProcessError(
            status, ["tix"], stderr=self.diagnostic if stderr is None else stderr,
        )

    @contextmanager
    def scenario(self, reads, writes, *, verify=None, destination=None):
        timeline = Mock()
        timeline.check.side_effect = [
            SourceNotFound("absent") if record is None else record for record in reads
        ]
        timeline.run.side_effect = writes
        timeline.verify.side_effect = verify
        publisher = publication.SignedPublication(["tix"], self.revision, timeline.verify)
        stderr = BytesIO()
        with (
            patch.object(publisher, "prepare", return_value=SimpleNamespace(sha256=self.checksum)),
            patch("repository_ontology_transport.SignedSource.check", timeline.check),
            patch.object(publication.subprocess, "run", timeline.run),
            patch.object(publication.sys, "stderr", SimpleNamespace(buffer=stderr)),
        ):
            yield (lambda: publisher.reconcile(destination or self.destination, "specification", GRAPH),
                   timeline, stderr)

    def test_exact_limit_continues_the_identical_write_after_signed_read_and_main_check(self):
        before, after = self.source(), self.source(4, self.checksum)
        output = b"success diagnostic\n"
        success = subprocess.CompletedProcess(["tix"], 0, stderr=output)
        with self.scenario([before, before, after], [self.limit(), success]) as (reconcile, timeline, stderr):
            self.assertEqual(reconcile(), "published")
            self.assertEqual([entry[0] for entry in timeline.mock_calls],
                             ["check", "verify", "run", "check", "verify", "run", "check"])
            first, second = timeline.run.call_args_list
            self.assertEqual(first, second)
            self.assertEqual(first.args[0][-4:], [
                "--operation", self.revision + "-3", "--expected-version", "3",
            ])
            self.assertIs(first.kwargs["input"], GRAPH)
            self.assertEqual(first.kwargs["stderr"], subprocess.PIPE)
            self.assertEqual(stderr.getvalue(), self.diagnostic + output)

    def test_signed_readback_reconciles_a_landed_write_on_either_attempt(self):
        before, after = self.source(), self.source(4, self.checksum)
        unrelated = self.limit(b"tix: another ambiguous write\n")
        for errors, reads in (([self.limit()], [before, after]),
                              ([self.limit(), unrelated], [before, before, after])):
            with self.subTest(writes=len(errors)), self.scenario(reads, errors) as (reconcile, timeline, stderr):
                self.assertEqual(reconcile(), "verified")
                self.assertEqual(timeline.run.call_count, len(errors))
                self.assertEqual(stderr.getvalue(), b"".join(error.stderr for error in errors))

    def test_second_limit_preserves_error_and_never_writes_third_time(self):
        before = self.source()
        first, second = self.limit(), self.limit()
        with self.scenario([before, before, before], [first, second]) as (reconcile, timeline, stderr):
            with self.assertRaises(subprocess.CalledProcessError) as caught:
                reconcile()
            self.assertIs(caught.exception, second)
            self.assertEqual(timeline.run.call_count, 2)
            self.assertEqual(timeline.check.call_count, 3)
            self.assertEqual(stderr.getvalue(), self.diagnostic * 2)

    def test_wrong_code_or_inexact_diagnostic_does_not_continue(self):
        before = self.source()
        for error in (self.limit(status=1), self.limit(status=2),
                      self.limit(self.diagnostic.removeprefix(b"tix: ")),
                      self.limit(b"another: " + self.diagnostic),
                      self.limit(self.diagnostic + b"extra context"),
                      self.limit(b"tix: request outcome unknown: other failure\n")):
            with self.subTest(status=error.returncode, stderr=error.stderr), \
                 self.scenario([before, before], [error]) as (reconcile, timeline, stderr):
                with self.assertRaises(subprocess.CalledProcessError) as caught:
                    reconcile()
                self.assertIs(caught.exception, error)
                self.assertEqual(timeline.run.call_count, 1)
                self.assertEqual(stderr.getvalue(), error.stderr)

    def test_missing_or_changed_signed_source_does_not_continue(self):
        before = self.source()
        for initial, intervening in ((before, None), (None, None), (None, before),
                                     (before, self.source(4)), (before, self.source(3, "d" * 64))):
            with self.subTest(initial=initial, intervening=intervening), \
                 self.scenario([initial, intervening], [self.limit()]) as (reconcile, timeline, _):
                with self.assertRaises(subprocess.CalledProcessError):
                    reconcile()
                self.assertEqual(timeline.run.call_count, 1)
                self.assertEqual(timeline.verify.call_count, 1)

    def test_stale_main_prevents_continuation(self):
        before = self.source()
        with self.scenario([before, before], [self.limit()], verify=[None, ValueError("stale main")]) as (
            reconcile, timeline, _
        ):
            with self.assertRaisesRegex(ValueError, "stale main"):
                reconcile()
            self.assertEqual(timeline.run.call_count, 1)
            self.assertEqual(timeline.verify.call_count, 2)

    def test_continuation_success_still_requires_signed_checksum_verification(self):
        before = self.source()
        success = subprocess.CompletedProcess(["tix"], 0, stderr=b"")
        with self.scenario([before, before, before], [self.limit(), success]) as (reconcile, timeline, _):
            with self.assertRaisesRegex(ValueError, "legacy RDF representation"):
                reconcile()
            self.assertEqual(timeline.run.call_count, 2)

    def test_immutable_attempt_uses_revision_but_does_not_continue_absence(self):
        after = CommittedSource(publication.HISTORY, "specification", 1, self.checksum, ())
        for readback in [None, after]:
            with self.subTest(landed=readback is not None), \
                 self.scenario([None, readback], [self.limit()], destination=publication.HISTORY) as (
                     reconcile, timeline, _
                 ):
                if readback is None:
                    with self.assertRaises(subprocess.CalledProcessError):
                        reconcile()
                else:
                    self.assertEqual(reconcile(), "verified")
                self.assertEqual(timeline.run.call_count, 1)
                self.assertEqual(timeline.run.call_args.args[0][-4:], [
                    "--operation", self.revision, "--expected-version", "0",
                ])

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
            return subprocess.CompletedProcess(command, 0, stderr=b"")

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
