import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import code_search_benchmark as b
else:
    import code_search_benchmark as b


class SearchBenchmark(unittest.TestCase):
    def test_unique_marker_and_offsets(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "a"
            p.write_bytes("é\r\nmarker\n".encode())
            self.assertEqual(b.marker(p, "marker"), 2)
            self.assertEqual(b.position(p, 4), 2)
            for bad in [1, -1, 99]:
                with self.assertRaises(ValueError):
                    b.position(p, bad)
            p.write_text("marker\nother\nmarker")
            for bad in ["marker", "not present"]:
                with self.assertRaises(ValueError):
                    b.marker(p, bad)

    def test_reviewed_target(self):
        symbol = "a" * 64
        row = (f'<{b.repro.CODE}/symbol/{symbol}> a code:Symbol ; a code:PythonFunction ; '
               'code:physicalMemberOf <urn:mod> ; code:label "abc" ; '
               'code:startByte 14 ; code:endByte 19 .')
        self.assertEqual(b.offset([row], symbol), 14)
        for rows in [[], [row, row], [row.replace(symbol, "x" * 64)]]:
            with self.assertRaises(ValueError):
                b.offset(rows, symbol)

    def test_recall_deduplicates_and_exact_requires_start(self):
        gold = [("a", 12), ("b", 9), ("c", 2)]
        rows = [("a", 10, 12), ("a", 10, 12), ("b", 9, 10),
                ("d", 1, 4), ("c", 1, 1), ("c", 2, 2)]
        self.assertEqual(b.score(gold, rows), (2, 1))
        self.assertEqual(b.score(gold, []), (0, 0))

    def test_abort_on_invalid_reply(self):
        good = dict(query="q", results=[dict(file_path="a", start_line=2, end_line=4)])
        self.assertEqual(b.decode("semble", "q", good), [("a", 2, 4)])
        cov = dict(dangling_links=0, cache_persisted=True, reparsed_modules=0,
                   skipped_malformed=0, typo_budget_exhausted=False, complete=False)
        ok = dict(version=2, status="current", coverage=cov,
                  results=[dict(path="a", line=3)])
        self.assertEqual(b.decode("tix", "q", ok), [("a", 3, 3)])
        for tool, row in [("semble", dict(good, query="other")),
                          ("semble", dict(good, results=good["results"] * 6)),
                          ("semble", dict(good, results=[dict(file_path="a", start_line=0, end_line=2)])),
                          ("tix", dict(ok, status="stale")), ("tix", dict(ok, version=1)),
                          ("tix", dict(ok, coverage=dict(cov, dangling_links=1))),
                          ("tix", dict(ok, coverage=dict(cov, reparsed_modules=3)))]:
            with self.assertRaises(ValueError):
                b.decode(tool, "q", row)

    def test_interleave_and_budget(self):
        def run(tool, query):
            calls.append(tool)
            return dict(tool=tool, query=query, wall_ms=250, hits=[("a", 3, 3)])

        cases = [("concept", "q", [("a", 3)])]
        calls = []
        samples = b.rounds(cases, run, 20)
        self.assertEqual(calls, ["tix", "semble", "semble", "tix"] * 10)
        samples[0]["wall_ms"] = 300
        report = b.summarize(cases, samples)
        self.assertEqual(report["concept"]["tix"]["p95_ms"], 250)
        self.assertTrue(report["concept"]["eligible"])
        samples[4]["wall_ms"] = 301
        self.assertFalse(b.summarize(cases, samples)["concept"]["eligible"])
        samples[4]["wall_ms"] = 200
        samples[0]["hits"] = []
        self.assertFalse(b.summarize(cases, samples)["concept"]["eligible"])

    def test_fixed_reviewed_positions(self):
        # Resolve checked-in path/role pairs independently of the ranking under test.
        paths = [p for p, _ in b.MAPPED]
        links = json.loads(Path("docs/ontology/code-links.json").read_bytes())["mappings"]
        files = []
        with tempfile.TemporaryDirectory() as tmp:
            for item in links:
                if item["path"] in paths and item["capability"] == b.CAP:
                    iri = item["target"]
                    file = Path(tmp) / iri
                    file.write_text(f'<{b.repro.CODE}/symbol/{iri}> <{b.repro.CODE}/startByte> "0" .')
                    files.append(("split.ttl", file, 500))
            with patch.object(b.repro, "artifact_files", return_value=files):
                spec = b.cases()
                self.assertEqual(spec[-1][2], [(p, 1) for p in paths])
                self.assertGreaterEqual(len(spec) * b.ROUNDS, 20)
                files.pop()
                with self.assertRaisesRegex(ValueError, "expected one start"):
                    b.cases()

    def test_capability_credit_and_latency(self):
        cases = [("capability", "modules", [("x", 3)])]
        rows = [dict(tool=t, query="modules", wall_ms=25, hits=[("x", 3, 3)],
                     linked=[False]) for t in b.TOOLS]
        self.assertFalse(b.summarize(cases, rows)["capability"]["eligible"])
        rows[0]["linked"] = [True]
        self.assertTrue(b.summarize(cases, rows)["capability"]["eligible"])
        rows[0]["coverage"] = {"typo_budget_exhausted": True}
        self.assertFalse(b.summarize(cases, rows)["capability"]["eligible"])

    def test_package_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "bin" / "semble"
            with self.assertRaises(ValueError):
                b.package_version(binary)
            metadata = Path(tmp) / "lib/python3.12/site-packages/semble-1.2.dist-info"
            metadata.mkdir(parents=True)
            (metadata / "METADATA").write_text("Name: semble\nVersion: 1.2\n")
            self.assertEqual(b.package_version(binary), "1.2")

    def test_semble_search_argv(self):
        binary = Path("/fixture/semble")
        env = {"HF_HUB_OFFLINE": "1", "HOME": "/tmp/isolated"}
        query = "delegated authority"
        with patch.object(b, "timed", return_value=(
                json.dumps(dict(query=query, results=[])), {"wall_ms": 2})) as invoke:
            b.sample("semble", query, [binary], env, cold=True)
            invoke.assert_called_once_with(
                [binary, "search", query, ".", "-k", "5", "--max-snippet-lines", "0",
                 "--content", "code", "docs"], env, timeout=300)

    def test_semble_preflight_before_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            launcher = Path(tmp) / "semble"
            launcher.write_text("#!/bin/sh\nexit 3\n")
            launcher.chmod(0o700)
            args = b.argparse.Namespace(semble=launcher, cli="tix", cli_sha256="",
                                        rustc=None, rust_analyzer=None, commit="a"*40)
            with patch.dict(b.os.environ, TMPDIR=tmp, HF_HOME=tmp), \
                    patch.object(b, "guard"), patch.object(b, "package_version"), \
                    patch.object(b.repro, "pin_toolchain", return_value=(None, None, {})), \
                    patch.object(b.repro, "pin_cli"), patch.object(b, "generate", side_effect=AssertionError("premature generation")) as gen:
                with self.assertRaises(b.subprocess.CalledProcessError) as exc:
                    b.measure(args, {})
                self.assertEqual(exc.exception.cmd, [launcher.resolve(), "search", "--help"])
                gen.assert_not_called()

    def test_abort_first_error(self):
        with patch.object(b, "timed", side_effect=ValueError("tool")) as call:
            with self.assertRaisesRegex(ValueError, "tool"):
                b.sample("semble", "q", ["semble"], {})
            call.assert_called_once()

    def test_fail_before_generation(self):
        with patch.object(b.repro, "pin_cli", side_effect=b.repro.VerificationError("bad pin")), \
                patch.object(b, "guard"), patch.object(b, "generate") as gen:
            with self.assertRaisesRegex(b.repro.VerificationError, "bad pin"):
                b.measure(b.argparse.Namespace(cli=Path("/bad"), cli_sha256="", commit="a"*40), {})
            gen.assert_not_called()


if __name__ == "__main__":
    unittest.main()
