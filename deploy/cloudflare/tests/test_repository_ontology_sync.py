import hashlib
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from rdflib import Literal, URIRef, XSD
from rdflib.compare import isomorphic

from publish_ontology import canonical_graph_bytes, history_graph, read_ontology

try:
    import repository_ontology_sync as sync
except ModuleNotFoundError as error:
    if error.name != "repository_ontology_sync":
        raise
    sync = None


FAMILY = "specification"
ROOT = "docs/ontology/specification.ttl"
MODULE = "docs/ontology/specification/a.ttl"
OTHER = "docs/ontology/specification/b.ttl"
INCOMING = "docs/ontology/specification/incoming.ttl"
REPOSITORY = "https://github.com/Epiphytic/tixology/blob/main/"
IMPORTS = "http://www.w3.org/2002/07/owl#imports"
TYPE = "http://www.w3.org/2001/XMLSchema#integer"
A = b'<urn:s> <urn:p> "01"^^<' + TYPE.encode() + b'> .\n'
B = b'<urn:t> <urn:q> "before" .\n'


def imports(path):
    return f"<urn:root> <{IMPORTS}> <{REPOSITORY}{path}> .\n".encode()


def graph(files):
    return read_ontology(files.__getitem__, FAMILY).graph


def fixture():
    return {ROOT: imports(MODULE) + imports(OTHER), MODULE: A, OTHER: B}


def git(repo, *args, data=None):
    command = ["git", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
               "-C", str(repo), *args]
    return subprocess.run(command, input=data, capture_output=True, check=True).stdout


def save(repo, files):
    for path, raw in files.items():
        file = repo / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(raw)


class RepositoryOntologySync(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(sync, "repository ontology sync API is not implemented")

    def apply(self, local, result, expected):
        self.assertEqual(result.conflicts, ())
        self.assertTrue(result.patch)
        with TemporaryDirectory() as directory:
            repo = Path(directory)
            git(repo, "init", "-q")
            save(repo, local)
            git(repo, "add", ".")
            git(repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.com",
                "commit", "-qm", "fixture")
            git(repo, "apply", "--check", "-", data=result.patch)
            git(repo, "apply", "-", data=result.patch)
            actual = sync.read_worktree_snapshot(repo, FAMILY)
            self.assertTrue(isomorphic(graph(actual), expected))
            self.assertEqual(canonical_graph_bytes(graph(actual)), canonical_graph_bytes(expected))
            return actual

    def test_manifest_literal_golden_vectors(self):
        path = "docs/ontology/vocabulary.ttl"
        raw = b'<urn:s> <urn:p> "a" .\n'
        # Literal wire vector, independent of the manifest encoder.
        wire = bytes.fromhex(
            "7469786f6c6f67792d7265706f7369746f72792d6d616e69666573742d76310a"
            "000000010000001c646f63732f6f6e746f6c6f67792f766f636162756c6172792e74746c"
            "652e94b47085df6aa4f6d4d788dff210777e07819a85cae30a1f6e94c16525e6"
        )
        digest = "ddc1e682a4d654ddc0b4c81eb31a0bf4404a145ed5187f1e36f6d3830c5965b5"
        file_digest = "652e94b47085df6aa4f6d4d788dff210777e07819a85cae30a1f6e94c16525e6"
        self.assertEqual(hashlib.sha256(wire).hexdigest(), digest)
        manifest = sync.source_manifest("vocabulary", {path: raw})
        self.assertEqual(manifest.entries, ((path, file_digest),))
        self.assertEqual(manifest.manifest_sha256, digest)
        self.assertEqual(manifest.graph_sha256, file_digest)
        self.assertEqual(manifest.manifest_profile, "tixology-repository-manifest-v1")
        self.assertEqual(manifest.graph_profile, "tixology-canonical-graph-v1")

    def test_two_file_manifest_order_and_blank_component_golden(self):
        root = imports(MODULE)
        module = b'<urn:s> <urn:p> [ <urn:q> "a" ] .\n'
        manifest = sync.source_manifest(FAMILY, {MODULE: module, ROOT: root})
        self.assertEqual(manifest.entries, (
            (ROOT, "dc66058f06fe758717d5447df96a83023eb62ae4edbb272bed8cf143d090eb22"),
            (MODULE, "6b6d528d013675c0aa470d8fed6ed341a664618fefbee9b875265dbd17e3939f"),
        ))
        # Header, u32 count 2, u32 length 31 + path + file digest,
        # then u32 length 33 + path + file digest.
        self.assertEqual(manifest.manifest_sha256,
                         "b968a6dbf025c1dcd3a07ce53dc10d703839ec7e0b0de63cacf04a7be98010a7")
        canonical = root + b'<urn:s> <urn:p> _:c0b0 .\n_:c0b0 <urn:q> "a" .\n'
        golden = "140f85e3e17bada2756387eb9ac2a715977681a5d2354df31f50dd362677d19b"
        self.assertEqual(hashlib.sha256(canonical).hexdigest(), golden)
        self.assertEqual(manifest.graph_sha256, golden)

    def test_labeled_blank_component_patch_is_deterministic(self):
        base = fixture()
        extra = b'<urn:s> <urn:detail> _:a .\n_:a <urn:value> [ <urn:p> "a" ] .\n'
        remote = {**base, MODULE: A + extra}
        reordered = {**base, MODULE: b'_:b <urn:p> "a" .\n_:c <urn:value> _:b .\n'
                                     b'<urn:s> <urn:detail> _:c .\n' + A}
        first = sync.plan_patch(FAMILY, base, base, graph(remote))
        self.assertEqual(first, sync.plan_patch(FAMILY, base, base, graph(reordered)))
        self.apply(base, first, graph(remote))

    def test_rdf11_string_type_from_supplied_graph_is_equivalent(self):
        base = fixture()
        remote = graph(base)
        subject, predicate = URIRef("urn:t"), URIRef("urn:q")
        remote.remove((subject, predicate, None))
        remote.add((subject, predicate, Literal("before", datatype=XSD.string)))
        result = sync.plan_patch(FAMILY, base, base, remote)
        self.assertEqual((result.patch, result.conflicts), (b"", ()))

    def test_manifest_and_noop_survive_move_prefix_sort_and_blank_rename(self):
        base = fixture()
        blank = b'<urn:s> <urn:detail> [ <urn:q> "detail" ] .\n'
        base[MODULE] += blank
        local = {ROOT: imports(OTHER) + imports(MODULE), MODULE: b"# moved\n",
                 OTHER: b"@prefix u: <urn:> .\n_:changed u:q \"detail\" .\n"
                        b"u:s u:detail _:changed .\n" + A + B}
        before = sync.source_manifest(FAMILY, base)
        after = sync.source_manifest(FAMILY, local)
        self.assertEqual(before.graph_sha256, after.graph_sha256)
        self.assertNotEqual(before.manifest_sha256, after.manifest_sha256)
        self.assertTrue(all(a[1] != b[1] for a, b in zip(before.entries, after.entries)))
        plan = sync.plan_patch(FAMILY, base, local, graph(base))
        self.assertEqual((plan.patch, plan.conflicts, plan.changed_paths), (b"", (), ()))

    def test_remote_only_patch_preserves_formatting_and_lexical_literals(self):
        base = fixture()
        base[MODULE] = (b"# keep this\r\n@prefix u: <urn:> .\r\n"
                        b'u:s u:p "01"^^<' + TYPE.encode() + b'> ; # inline note\r\n'
                        b'    u:q "keep" . # trailing note\r\n'
                        b'u:untouched     u:q "caf\xc3\xa9" .')
        remote = graph({**base, MODULE: base[MODULE].replace(b'"01"', b'"002"')})
        plan = sync.plan_patch(FAMILY, base, base, remote)
        self.assertEqual(plan.changed_paths, (MODULE,))
        self.assertEqual(plan, sync.plan_patch(FAMILY, base, dict(reversed(list(base.items()))), remote))
        actual = self.apply(base, plan, remote)
        self.assertEqual(actual[ROOT], base[ROOT])
        self.assertEqual(actual[OTHER], base[OTHER])
        for part in (b"# keep this\r\n", b"# inline note", b"# trailing note",
                     b'u:untouched     u:q "caf\xc3\xa9" .', b'"002"'):
            self.assertIn(part, actual[MODULE])

    def test_local_only_and_disjoint_concurrent_edits(self):
        base = fixture()
        local = {**base, MODULE: base[MODULE] + b'<urn:s> <urn:local> "keep" .\n'}
        no_op = sync.plan_patch(FAMILY, base, local, graph(base))
        self.assertEqual((no_op.patch, no_op.conflicts), (b"", ()))
        remote_files = {**base, MODULE: A.replace(b'"01"', b'"02"')}
        expected = {**local, MODULE: local[MODULE].replace(b'"01"', b'"02"')}
        self.apply(local, sync.plan_patch(FAMILY, base, local, graph(remote_files)), graph(expected))

    def test_overlapping_replacements_and_shared_result(self):
        base = fixture()
        local = {**base, MODULE: A.replace(b'"01"', b'"02"')}
        remote = {**base, MODULE: A.replace(b'"01"', b'"03"')}
        result = sync.plan_patch(FAMILY, base, local, graph(remote))
        self.assertEqual(result.patch, b"")
        self.assertEqual(result.conflicts[0].paths, (MODULE,))
        self.assertEqual(result.conflicts[0].subjects, ("urn:s",))
        shared = sync.plan_patch(FAMILY, base, local, graph(local))
        self.assertEqual((shared.patch, shared.conflicts), (b"", ()))

    def test_replacement_follows_moved_statement(self):
        base = fixture()
        local = {**base, MODULE: b"# moved\n", OTHER: A + B}
        remote = {**base, MODULE: A.replace(b'"01"', b'"02"')}
        result = sync.plan_patch(FAMILY, base, local, graph(remote))
        self.assertEqual(result.changed_paths, (OTHER,))
        actual = self.apply(local, result, graph(remote))
        self.assertEqual(actual[MODULE], local[MODULE])

    def test_large_module_keeps_separate_reviewable_hunks(self):
        base = fixture()
        middle = b"".join(f"# Retained annotation {index}\n".encode() for index in range(2500))
        base[MODULE] = A + middle
        replacement = A.replace(b'"01"', b'"02"')
        remote = {**base, MODULE: replacement + middle}
        result = sync.plan_patch(FAMILY, base, base, graph(remote))
        self.assertLess(len(result.patch), 1500)
        self.assertEqual(result.patch.count(b"@@ -"), 2)
        self.assertNotIn(b"Retained annotation 1249", result.patch)
        applied = self.apply(base, result, graph(remote))
        self.assertIn(middle, applied[MODULE])
        self.assertEqual(applied[OTHER], B)

    def test_removing_final_import_does_not_add_blank_line(self):
        base = fixture()
        remote = {ROOT: imports(MODULE), MODULE: A}
        result = sync.plan_patch(FAMILY, base, base, graph(remote))
        applied = self.apply(base, result, graph(remote))
        self.assertEqual(applied[ROOT], remote[ROOT])

    def test_duplicate_removal_and_ambiguous_replacement(self):
        base = fixture()
        base[MODULE] += A
        base[OTHER] += A
        remote = {**base, MODULE: b"", OTHER: B}
        self.apply(base, sync.plan_patch(FAMILY, base, base, graph(remote)), graph(remote))
        remote[MODULE] = A.replace(b'"01"', b'"02"')
        conflict = sync.plan_patch(FAMILY, base, base, graph(remote))
        self.assertEqual(conflict.patch, b"")
        self.assertEqual(conflict.conflicts[0].paths, (MODULE, OTHER))

    def test_disconnected_duplicate_can_remain_byte_identical(self):
        base = fixture()
        base[OTHER] += A
        remote = {ROOT: imports(OTHER), OTHER: base[OTHER]}
        result = sync.plan_patch(FAMILY, base, base, graph(remote))
        self.assertEqual(result.changed_paths, (ROOT,))
        self.assertEqual(self.apply(base, result, graph(remote))[MODULE], A)

    def test_blank_component_replacement_and_disjoint_edit(self):
        base = fixture()
        base[MODULE] += b'<urn:s> <urn:detail> _:x .\n_:x <urn:v> "old" .\n'
        local = {**base, MODULE: base[MODULE].replace(b"_:x", b"_:renamed") + b"# keep\n"}
        remote = {**base, MODULE: base[MODULE].replace(b'"old"', b'"new"')}
        result = sync.plan_patch(FAMILY, base, local, graph(remote))
        applied = self.apply(local, result, graph(remote))
        self.assertIn(b"# keep", applied[MODULE])

    def test_anonymous_component_replacement_keeps_its_unique_owner(self):
        base = fixture()
        base[MODULE] += b'[] <urn:anonymous> "old" .\n'
        remote = {**base, MODULE: base[MODULE].replace(b'"old"', b'"new"')}
        plan = sync.plan_patch(FAMILY, base, base, graph(remote))
        self.assertEqual(plan.changed_paths, (MODULE,))
        self.apply(base, plan, graph(remote))

    def test_concurrent_independent_imports_are_set_additions(self):
        base = {ROOT: b"# links\n"}
        local = {ROOT: base[ROOT] + imports(MODULE), MODULE: A}
        remote = {ROOT: base[ROOT] + imports(OTHER), OTHER: B}
        expected = {**local, **remote, ROOT: base[ROOT] + imports(MODULE) + imports(OTHER)}
        plan = sync.plan_patch(FAMILY, base, local, graph(remote), subject_modules={"urn:t": OTHER})
        self.apply(local, plan, graph(expected))

    def test_module_creation_deletion_and_new_subject_rules(self):
        base = fixture()
        fresh = b'<urn:new> <urn:p> "new" .\n'
        remote = {ROOT: imports(OTHER) + imports(INCOMING), OTHER: B, INCOMING: fresh}
        result = sync.plan_patch(FAMILY, base, base, graph(remote))
        actual = self.apply(base, result, graph(remote))
        self.assertNotIn(MODULE, actual)
        self.assertIn(fresh, actual[INCOMING])
        self.assertEqual(actual[OTHER], B)

        remote = {**base, ROOT: base[ROOT] + fresh}
        default = self.apply(base, sync.plan_patch(FAMILY, base, base, graph(remote)), graph(remote))
        mapped = sync.plan_patch(FAMILY, base, base, graph(remote), subject_modules={"urn:new": OTHER})
        self.assertIn(fresh, default[ROOT])
        self.assertIn(fresh, self.apply(base, mapped, graph(remote))[OTHER])

    def test_reject_paths_and_bound_inputs(self):
        base = fixture()
        for unsafe in ("../escape.ttl", "/abs.ttl", "docs/ontology/history/x.ttl",
                       "docs/ontology/specification/../specification/a.ttl",
                       "docs/ontology/specification/x\\y.ttl"):
            with self.subTest(unsafe=unsafe), self.assertRaises(ValueError):
                sync.source_manifest(FAMILY, {**base, unsafe: b""})
        remote = history_graph(imports("docs/ontology/history/escape.ttl"))
        self.assertTrue(sync.plan_patch(FAMILY, base, base, remote).conflicts)
        with patch.object(sync, "MAX_RAW_BYTES", 16), self.assertRaisesRegex(ValueError, "limit"):
            sync.source_manifest(FAMILY, base)
        with patch.object(sync, "MAX_TRIPLES", 1), self.assertRaisesRegex(ValueError, "limit"):
            sync.plan_patch(FAMILY, base, base, graph(base))

    def test_source_line_budget(self):
        base = fixture()
        raw = b"\n" * 9
        with patch.object(sync, "MAX_SOURCE_LINES", 8):
            with self.assertRaisesRegex(ValueError, "line.*limit"):
                sync.source_manifest(FAMILY, {**base, OTHER: raw})

    def test_case_aliases_cannot_claim_existing_paths(self):
        base = fixture()
        alias = INCOMING.replace("incoming", "Incoming")
        with self.assertRaisesRegex(ValueError, "case"):
            sync.source_manifest(FAMILY, {**base, INCOMING: b"", alias: b""})
        local = {**base, alias: b"# existing local file\n"}
        remote = graph({**base, ROOT: base[ROOT] + imports(INCOMING), INCOMING: b""})
        result = sync.plan_patch(FAMILY, base, local, remote)
        self.assertEqual(result.patch, b"")
        self.assertEqual(result.conflicts[0].paths, (alias, INCOMING))

    def test_worktree_rejects_ignored_case_variant_of_module_extension(self):
        with TemporaryDirectory() as directory:
            repo = Path(directory)
            save(repo, {**fixture(), INCOMING[:-3] + "TTL": b"# local file\n"})
            with self.assertRaisesRegex(ValueError, "case"):
                sync.read_worktree_snapshot(repo, FAMILY)

    def test_canonicalization_bounds_dense_blank_component(self):
        base = fixture()
        raw = b"".join(f"_:x <urn:p> <urn:item:{i}> .\n".encode() for i in range(2049))
        remote = graph({**base, MODULE: raw})
        with self.assertRaisesRegex(ValueError, "component.*limit"):
            sync.plan_patch(FAMILY, base, base, remote)

    def test_protected_locally_changed_and_unrelated_modules(self):
        base = fixture()
        local = {**base, MODULE: A + b"# local comment\n", INCOMING: b"# unrelated\n"}
        remote_graph = graph({ROOT: imports(OTHER), OTHER: B})
        result = sync.plan_patch(FAMILY, base, local, remote_graph)
        self.assertEqual(result.patch, b"")
        self.assertEqual(result.conflicts[0].reason, "locally_changed_module_removal")
        unrelated = sync.plan_patch(FAMILY, base, local, graph({**base, OTHER: B + A}))
        self.assertEqual((unrelated.patch, unrelated.conflicts), (b"", ()))
        self.assertEqual(sync.source_manifest(FAMILY, base),
                         sync.source_manifest(FAMILY, {**base, INCOMING: b"# unused\n"}))

    def test_blank_multiplicity_and_scope_survive_reordered_labels(self):
        base = fixture()
        component = b'<urn:s> <urn:detail> _:x .\n_:x <urn:q> "b" .\n'
        base[MODULE] += component
        base[OTHER] += component
        remote = {**base, OTHER: B, MODULE: A + component.replace(b"_:x", b"_:renamed")}
        result = sync.plan_patch(FAMILY, base, base, graph(remote))
        self.assertEqual(result.patch, b"")
        self.assertEqual(result.conflicts[0].reason, "ambiguous_blank_node_removal")
        self.assertEqual(result.conflicts[0].paths, (MODULE, OTHER))
        new_component = component.replace(b'"b"', b'"c"').replace(b"_:x", b"_:y")
        local = {**base, OTHER: B + component + b'<urn:t> <urn:independent> "keep" .\n'}
        remote = {**base, ROOT: base[ROOT] + new_component}
        # The two existing owners make a third component ambiguous.
        self.assertTrue(sync.plan_patch(FAMILY, base, local, graph(remote)).conflicts)

    def test_read_only_git_and_worktree_snapshots(self):
        original = fixture()
        with TemporaryDirectory() as directory:
            repo = Path(directory)
            git(repo, "init", "-q")
            save(repo, original)
            git(repo, "add", ".")
            git(repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.com",
                "commit", "-qm", "fixture")
            revision = git(repo, "rev-parse", "HEAD").decode().strip()
            changed = {**original, MODULE: b"# worktree\n"}
            save(repo, changed)
            self.assertEqual(sync.read_git_snapshot(repo, revision, FAMILY), original)
            self.assertEqual(sync.read_worktree_snapshot(repo, FAMILY), changed)
            with self.assertRaises(ValueError):
                sync.read_git_snapshot(repo, "HEAD", FAMILY)
            (repo / MODULE).unlink()
            (repo / MODULE).symlink_to(repo / OTHER)
            with self.assertRaisesRegex(ValueError, "non_regular"):
                sync.read_worktree_snapshot(repo, FAMILY)


if __name__ == "__main__":
    unittest.main()
