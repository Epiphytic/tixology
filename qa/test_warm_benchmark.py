"""Check the isolation comparison before accepting any measured results."""

import unittest

from warm_benchmark import summarize


def samples():
    return [
        dict(mode=mode, kind="sample", index=i, output_sha256=f"{i:064x}",
             startup_ms=0, run_ms=i, elapsed_ms=i+2, cleanup_ms=2, worker=1,
             guest_cpu_ticks=i, guest_mem_avail_kib_before=100, guest_mem_avail_kib_after=90,
             workspace_disk_bytes_before=4, workspace_disk_bytes_after=9,
             cache_hit=i > 1 and mode == "process", download_bytes=0)
        for mode in ("vm", "container", "process", "worktree") for i in range(1, 21)
    ]


class Benchmark(unittest.TestCase):
    def test_nearest_rank_and_resource_deltas(self):
        result = summarize(samples())["process"]
        self.assertEqual(result["elapsed_ms"], dict(p50=12, p95=21, max=22))
        self.assertEqual(result["cache_hits"], 19)
        self.assertEqual(result["available_kib_change"]["p50"], -10)
        self.assertEqual(result["disk_change_bytes"]["p50"], 5)

    def test_missing_duplicate_and_mismatched_results_rejected(self):
        rows = samples()
        for bad in (rows[:-1], rows + rows[:1], [*rows[:-1], dict(rows[-1], output_sha256="0"*64)],
                    [*rows[:-1], dict(rows[-1], run_ms=-1)]):
            with self.assertRaises(ValueError):
                summarize(bad)


if __name__ == "__main__":
    unittest.main()
