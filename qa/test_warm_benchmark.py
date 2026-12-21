"""Check the isolation comparison before accepting any measured results."""

import unittest

from warm_benchmark import summarize, verify_run


def samples():
    return [
        dict(mode=mode, kind="sample", index=i, output_sha256=f"{i:064x}",
             startup_ms=0, run_ms=i, elapsed_ms=i+2, cleanup_ms=2, worker=1,
             guest_cpu_ticks=i, guest_rx_bytes=0, guest_workspace_fs_used_bytes=40, guest_mem_avail_kib_before=100, guest_mem_avail_kib_after=90,
             workspace_disk_bytes_before=4, workspace_disk_bytes_after=9,
             cache_hit=i > 1 and mode == "process", download_bytes=0)
        for mode in ("vm", "container", "process", "worktree") for i in range(1, 21)
    ]


class Benchmark(unittest.TestCase):
    def test_setup_teardown_and_amortized_cost(self):
        data = [dict(kind="setup", mode=mode, image_sha256="a"*64,
                     lima_version="2.3.0", guest_boot_ms=30, prepare_ms=60, downloads_bytes=12,
                     git_version="git", podman_version="podman") for mode in ("process", "container", "worktree")]
        for mode in ("process", "container", "worktree"):
            data.append(dict(kind="teardown", mode=mode, cleanup_ms=10))
        data.extend(dict(kind="setup", mode="vm", index=i, image_sha256="a"*64,
                         lima_version="2.3.0") for i in range(1, 21))
        for mode in ("worktree", "process"):
            data.append(dict(kind="warmup", mode=mode, startup_ms=20, slots=1))
            data.append(dict(kind="batch", mode=mode, count=20, slots=1, elapsed_ms=500))
        report = verify_run(data + samples())
        self.assertEqual(report["vm"]["cache_hits"], 0)
        self.assertEqual(report["process"]["amortized_ms"], 31)
        self.assertEqual(report["container"]["amortized_ms"], 17.5)
        self.assertEqual(report["process"]["setup_download_bytes"], 12)
        for row in data:
            if row["mode"] == "worktree" and "slots" in row:
                row["slots"] = 2
                row["elapsed_ms"] = 150
        parallel = verify_run(data + samples())["worktree"]
        self.assertEqual(parallel["amortized_ms"], 13.5)
        self.assertEqual(parallel["elapsed_ms"]["p95"], 21)
        self.assertAlmostEqual(parallel["tickets_per_second"], 20_000 / 150)
        for invalid in (data[:3] + data[4:], data[:-1], data + data[:1]):
            with self.assertRaises(ValueError):
                verify_run(invalid + samples())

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
