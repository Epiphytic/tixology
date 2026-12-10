"""Check the deterministic E2 profile workload."""

from collections import defaultdict
import unittest
from unittest.mock import Mock

from profile import PUBLICATION_LIMIT, STAGE, measure_rdf_upload, rdf_workloads


class WorkloadTest(unittest.TestCase):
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
