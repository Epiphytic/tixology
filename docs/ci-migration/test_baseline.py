import unittest

from baseline import job_row, duration, distribution


class Baseline(unittest.TestCase):
    def test_sanitized(self):
        job = dict(id=10, run_id=100, run_attempt=2, name="checks / quality (lint, secret)",
                   labels=["secret", "Linux", "ARM64"], conclusion="success",
                   runner_name="secret", created_at="2026-12-24T00:00:00Z",
                   started_at="2026-12-24T00:00:01Z", completed_at="2026-12-24T00:00:04Z")
        row = job_row(job)
        self.assertNotIn("secret", str(row))
        self.assertEqual(row["pool"], "linux-arm64")
        self.assertEqual(row["stage"], "checks")
        self.assertEqual(duration(row), 3)
        for field in ("created_at", "conclusion", "id"):
            with self.assertRaises(ValueError):
                job_row(dict(job, **{field: "secret"}))

    def test_skips_and_clock_errors(self):
        row = dict(start="2026-12-24T00:00:04Z", end="2026-12-24T00:00:03Z", outcome="failure")
        self.assertIsNone(duration(row))
        self.assertIsNone(duration(dict(row, start=None)))
        self.assertIsNone(duration(dict(row, outcome="skipped", end=row["start"])))

    def test_nearest_rank(self):
        self.assertEqual(distribution(list(range(1, 21))), (20, 10.5, 19, 20))

    def test_parallel_path_and_utilization(self):
        from report import occupancy, critical
        rows = [dict(job=str(i), start=f"2026-12-24T00:00:0{start}Z",
                     end=f"2026-12-24T00:00:0{end}Z", stage=stage, outcome="success")
                for i, (stage, start, end) in enumerate([
                    ("select", 0, 1), ("checks", 1, 3), ("checks", 1, 4),
                    ("build", 5, 7), ("publish", 7, 9)])]
        self.assertEqual(occupancy(rows), (8, 10, 2))
        self.assertEqual(critical(rows), ["0", "2", "3", "4"])
        self.assertIsNone(critical(rows[1:]))
        self.assertIsNone(critical(rows + [dict(rows[2], end=rows[-1]["end"])]))

    def test_snapshot_integrity(self):
        from report import read
        from baseline import HERE
        expected = set()
        for file in ("runs.tsv", "prs.tsv"):
            for line in (HERE / file).read_text().splitlines():
                run, count = line.split()
                expected.update((run, str(i)) for i in range(1, int(count)+1))
        attempts, jobs = read("attempts"), read("jobs")
        self.assertEqual(len(expected), 77)
        self.assertEqual(len(attempts), len(expected))
        for rows in (attempts, jobs):
            self.assertEqual({(r["run"], r["attempt"]) for r in rows}, expected)
        self.assertEqual(len(jobs), 1092)
        self.assertEqual(len({j["job"] for j in jobs}), len(jobs))

    def test_retained_jobs_are_not_executed_twice(self):
        from report import executions, read
        jobs = read("jobs")
        actual = executions(read("attempts"), jobs)
        self.assertEqual(len(actual), 1092 - 200 - 216)
        self.assertEqual(sum(duration(r) or 0 for r in actual
                             if r["pool"] == "linux-x64"), 176714)
        with self.assertRaises(ValueError):
            executions(read("attempts"), [j for j in jobs if j["attempt"] != "1"])

    def test_cancelled_intervals_need_runner_and_steps(self):
        from baseline import cancellation_row
        job = dict(id=1, run_id=2, run_attempt=1, conclusion="cancelled",
                   runner_id=1234, steps=[{"name": "private"}])
        self.assertEqual(cancellation_row(job),
                         dict(run=2, attempt=1, job=1, assigned=1, steps=1))
        row = dict(outcome="cancelled", start="2026-12-24T00:00:01Z",
                   end="2026-12-24T00:00:05Z")
        self.assertEqual(duration(dict(row, **cancellation_row(job))), 4)
        for override in (dict(runner_id=None), dict(runner_id=0), dict(steps=[])):
            with self.assertRaises(ValueError):
                cancellation_row(dict(job, **override))
        for override in (dict(runner_id=None, steps=[]), dict(runner_id=0, steps=[])):
            self.assertIsNone(duration(dict(row, **cancellation_row(dict(job, **override)))))
        self.assertIsNone(duration(row))

    def test_cancellation_evidence_must_match_exactly(self):
        from report import attach_cancellations, read
        jobs = read("jobs")
        audit = read("cancellations")
        self.assertEqual(len(audit), 28)
        self.assertEqual(sum(duration(j) is not None for j in jobs
                             if j["outcome"] == "cancelled"), 12)
        for altered in (audit[:-1], audit + audit[:1], [dict(audit[0], run="0")] + audit[1:]):
            with self.assertRaises(ValueError):
                attach_cancellations(jobs, altered)
