"""Check the deterministic E2 profile workload."""

from collections import defaultdict
from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import profile
from profile import PUBLICATION_LIMIT, STAGE, measure_rdf_upload, rdf_workloads


class WorkloadTest(unittest.TestCase):
    def test_publication_timings_follow_each_sources_database_mode(self):
        workload = rdf_workloads()["named-1000"]
        modes = [(1, 999), (1, 10), (0, 200), (1, 30)]

        @contextmanager
        def host(state, **_):
            nonlocal database
            state.mkdir(exist_ok=True)
            database = state / "fixture.sqlite"
            with closing(sqlite3.connect(database)) as db, db:
                db.executescript("""
                    CREATE TABLE IF NOT EXISTS import_graphs (id);
                    CREATE TABLE IF NOT EXISTS rdf_publications (destination, source, version, payload_stage);
                    CREATE TABLE IF NOT EXISTS rdf_index_revisions (destination, source, version, ready);
                """)
            yield "fixture"

        def upload(post, get, binding, workload, observations, **_):
            source = binding["source"]
            ready, elapsed = (1, 0) if source == "restart-check" else modes[int(source.rsplit("-", 1)[1])]
            with closing(sqlite3.connect(database)) as db, db:
                key = (binding["destination"], source, 1)
                db.execute("INSERT INTO rdf_publications VALUES (?, ?, ?, ?)",
                           (*key, None if ready else "archive-stage"))
                if ready:
                    db.execute("INSERT INTO rdf_index_revisions VALUES (?, ?, ?, 1)", key)
            observations["commit"].append(elapsed)
            return {"result": "published"}

        database = None
        report = Mock()
        with patch.multiple(profile, native=host, rdf_http=lambda *_: (Mock(return_value={"id": "upload"}), Mock()),
                            rdf_workloads=lambda: {"named-1000": workload},
                            repository_workloads=lambda _: {}, measure_rdf_upload=upload,
                            rdf_report=report, rdf_storage=Mock(), profile_fanout=Mock()):
            profile.profile_rdf(SimpleNamespace(rdf_host="sqlite", samples=3,
                                               rdf_signer=Path("unused"), rdf_native=Path("unused"),
                                               rdf_worker_bundle=None, rdf_repository_revision=None))

        row = next(call.kwargs for call in report.call_args_list if "workload" in call.kwargs)
        self.assertEqual(row["warmup_publication_mode"], "indexed")
        self.assertEqual(row.get("publication_modes"), ["indexed", "archive", "indexed"])
        self.assertEqual(row["timings"], {
            "indexed": {"commit": {"n": 2, "p50_ms": 20, "p95_ms": 30}},
            "archive": {"commit": {"n": 1, "p50_ms": 200, "p95_ms": 200}},
        })

    def test_named_boundaries_and_graph_shapes(self):
        workloads = rdf_workloads()
        for count in (1000, 8192, 8193, 10000, 100000):
            workload = workloads[f"named-{count}"]
            lines = b"".join(workload.parts).splitlines()
            self.assertEqual(len(lines), count)
            self.assertEqual(len(set(lines)), count)
            self.assertEqual(workload.rejection, None if count <= 8192 else "publication-limit")
        for count in (256, 257):
            lines = b"".join(workloads[f"dense-{count}"].parts).splitlines()
            self.assertEqual(len(lines), count * 8)
            self.assertEqual(len({term for line in lines for term in line.split()
                                  if term.startswith(b"_:")}), count)
        visible = b"".join(workloads["visible"].parts).splitlines()
        hidden = b"".join(workloads["hidden"].parts).splitlines()
        self.assertEqual((len(visible), len(hidden)), (33, 4096))
        self.assertEqual({line.split()[0] for line in visible + hidden}, {b"<urn:profile:fanout>"})
        self.assertFalse(set(visible) & set(hidden))

    def test_oversized_manifest_records_rejection_without_transferring_parts(self):
        post = Mock(side_effect=[
            {"id": "upload"}, {"error": PUBLICATION_LIMIT}, {"state": "aborted"}, {"version": 0},
        ])
        get = Mock()
        timings = defaultdict(list)
        binding = {"destination": "/spec/profile/", "source": "named-100000"}

        result = measure_rdf_upload(post, get, binding, rdf_workloads()["named-100000"], timings)

        self.assertEqual(result, {"result": "rejected", "parts_sent": 0, "status": 413,
                                  "phase": "commit", "error": PUBLICATION_LIMIT})
        self.assertEqual([call.args[0] for call in post.call_args_list], [
            STAGE, f"{STAGE}/upload/commit", f"{STAGE}/upload/abort", f"{STAGE}/version",
        ])
        self.assertEqual(post.call_args_list[1].kwargs["status"], 413)
        self.assertEqual(set(timings), {"rejected-commit"})
        get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
