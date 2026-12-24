import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "deploy/hourly-build-check")
)
import retrospective_wake as wake


class Wake(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.calls = []
        self.reads = []
        self.now = 100000
        self.event = dict(
            time_us=self.now * 1000000,
            kind="comment",
            operation="status",
            signals=["syntax"],
            ref="a" * 64,
        )
        self.more = False

    def collect(self, cursor, size, tickets):
        self.reads.append((cursor, size, tickets))
        return [
            dict(
                task="a",
                status="completed",
                events=[self.event],
                gaps=["actions:more_pages"] if self.more else [],
            )
        ], ("next" if not cursor else None)

    def model(self, prompt):
        self.calls.append(prompt)
        return json.dumps([dict(id=0, cause="harness", confidence="high")])

    def tick(self, **kwargs):
        return wake.tick(self.root, self.now, self.collect, self.model, **kwargs)[
            "status"
        ]

    def test_schedule(self):
        self.assertEqual(self.tick(enabled=False), "disabled")
        self.assertFalse(self.reads)
        self.assertEqual(self.tick(size=3), "reviewed")
        self.assertEqual(self.tick(size=3), "early")
        self.now += 10800
        self.assertEqual(self.tick(size=3), "unchanged")
        self.assertEqual(self.reads, [(None, 3, ()), ("next", 3, ())])
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(len(list(self.root.glob("batch-*.json"))), 1)

    def test_overlap(self):
        with wake.supervisor.lock(self.root):
            self.assertEqual(self.tick(), "busy")
        self.assertFalse(self.reads)

    def test_manual(self):
        self.assertEqual(self.tick(tickets=("a",), dry=True), "dry-run")
        self.assertFalse(self.calls)
        with self.assertRaises(ValueError):
            self.tick(tickets=("a", "b"), size=1)
        self.assertEqual(self.tick(tickets=("a",)), "reviewed")
        self.assertEqual(self.tick(), "unchanged")
        self.assertEqual(self.reads[-1][0], None)

    def test_lookback_and_pages(self):
        self.more = True
        self.assertEqual(self.tick(), "collecting")
        self.more = False
        self.now += 600
        self.assertEqual(self.tick(lookback=100), "empty")
        self.assertFalse(self.calls)

    def test_failed_review_cost_and_retry(self):
        with self.assertRaises(ValueError):
            wake.tick(self.root, self.now, self.collect, lambda _: "bad", budget=1)
        self.now += 600
        self.assertEqual(self.tick(budget=1), "budget")
        self.now += 86400
        self.assertEqual(self.tick(budget=1), "reviewed")
        self.assertTrue(all(cursor is None for cursor, _, _ in self.reads))
        self.assertEqual(len(self.calls), 1)

    def test_plist_is_independent(self):
        job = wake.job(self.root, ["--enabled"])
        base = wake.supervisor.job(self.root, 3600)
        self.assertNotEqual(job["Label"], base["Label"])
        self.assertEqual(job["StartCalendarInterval"], base["StartCalendarInterval"])
        self.assertIn("--enabled", job["ProgramArguments"])
        self.assertNotIn("--cooldown", job["ProgramArguments"])

    def test_zero_budget_and_new_evidence(self):
        self.assertEqual(self.tick(budget=0), "budget")
        self.assertFalse(self.calls)
        self.assertEqual(self.tick(), "reviewed")
        self.event["ref"] = "b" * 64
        self.now += 3600
        self.assertEqual(self.tick(), "reviewed")
        self.assertEqual(len(self.calls), 2)

    def test_resume_frozen_chunks(self):
        def collect(*args):
            events = [
                dict(
                    self.event,
                    ref=f"{i:064x}",
                    operation=op,
                    signals=["syntax", "help"],
                )
                for i, op in enumerate(sorted(wake.review.OPERATIONS))
            ]
            return [dict(task="a", status="completed", events=events, gaps=[])], None

        def model(prompt):
            self.calls.append(prompt)
            return json.dumps(
                [
                    dict(id=r["id"], cause="harness", confidence="low")
                    for r in json.loads(prompt.splitlines()[-1])
                ]
            )

        self.assertEqual(
            wake.tick(self.root, self.now, collect, model, budget=1)["status"], "budget"
        )
        self.assertEqual(
            wake.tick(self.root, self.now + 3 * 86400, self.fail, model, budget=1)[
                "status"
            ],
            "reviewed",
        )
        self.assertEqual(len(self.calls), 2)
        self.assertNotEqual(*self.calls)

    def test_isolated_startup(self):
        import subprocess

        subprocess.run(
            [sys.executable, "-I", "-B", wake.__file__, "--help"],
            check=True,
            capture_output=True,
        )

    def test_transient_gap_preserves_page(self):
        def failed(*args):
            return [dict(task="a", events=[], gaps=["actions:read_failed"])], "next"

        self.assertEqual(
            wake.tick(self.root, self.now, failed, self.fail)["status"], "retry"
        )
        self.assertEqual(self.tick(), "reviewed")
        self.assertIsNone(self.reads[0][0])

    def test_resume_after_saved_report(self):
        from unittest.mock import patch

        save = wake.supervisor.save

        def crash(path, data):
            save(path, data)
            if path.name.startswith("batch-"):
                raise SystemExit

        with patch.object(wake.supervisor, "save", crash), self.assertRaises(
            SystemExit
        ):
            self.tick()
        self.assertEqual(self.tick(), "unchanged")
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(len(self.reads), 1)

    def test_unrelated_success_does_not_spend_budget(self):
        self.assertEqual(self.tick(), "reviewed")

        def extra(*args):
            data, cursor = self.collect(*args)
            data[0]["events"].append(
                dict(
                    self.event,
                    kind="command_execution",
                    ref="d" * 64,
                    attempt="run",
                    outcome="success",
                    signals=[],
                )
            )
            return data, cursor

        result = wake.tick(self.root, self.now + 3600, extra, self.fail)
        self.assertEqual(result["status"], "unchanged")

    def test_read_errors(self):
        from unittest.mock import patch
        import subprocess

        for code, gap in (
            (403, "unavailable"),
            (404, "unavailable"),
            (410, "archived"),
            (503, "read_failed"),
        ):
            result = subprocess.CompletedProcess([], 1, stderr=f"HTTP {code}".encode())
            with patch.object(
                subprocess, "run", return_value=result
            ), self.assertRaisesRegex(wake.history.Gap, gap):
                wake.history.cli("status", "a", command=["tix", "--profile", "reader"])

    def test_explicit_backfill_includes_open_epic(self):
        def epic(*args):
            data, cursor = self.collect(*args)
            data[0]["status"] = "open"
            return data, cursor

        dry = wake.tick(self.root, self.now, epic, self.fail, tickets=("a",), dry=True)
        self.assertEqual(dry["groups"], 1)
        self.assertEqual(dry["preview"][0]["evidence"][0]["ref"], self.event["ref"])
        self.assertEqual(
            wake.tick(self.root, self.now, epic, self.fail)["status"], "empty"
        )

    def test_moved_page_or_changed_coverage(self):
        def pair(*args):
            data, cursor = self.collect(*args)
            return data + [dict(data[0], task="b")], cursor

        wake.tick(self.root, self.now, pair, self.model)
        self.assertEqual(self.tick_at_next_hour(), "unchanged")
        self.event["signals"].append("help")
        self.assertEqual(self.tick_at_next_hour(), "reviewed")
        self.assertEqual(len(json.loads(self.calls[-1].splitlines()[-1])), 1)

    def tick_at_next_hour(self):
        self.now += 3600
        return self.tick()

    def test_stale_access_releases_pending(self):
        def denied(_):
            raise wake.history.Gap("unavailable")

        result = wake.tick(
            self.root, self.now, self.collect, self.fail, authorize=denied
        )
        self.assertEqual(result["status"], "access-changed")
        self.assertEqual(self.tick(), "reviewed")
        self.assertEqual(len(self.reads), 2)

    def test_bounded_retry(self):
        def mixed(*args):
            data, cursor = self.collect(*args)
            return data + [dict(task="b", events=[], gaps=["read_failed"])], cursor

        for i in range(3):
            result = wake.tick(self.root, self.now + 600 * i, mixed, self.model)
        self.assertEqual(result["status"], "reviewed")
        self.assertEqual(result["coverage"]["b"], ["read_failed"])

    def test_timeout_is_retryable(self):
        from unittest.mock import patch
        import subprocess

        with patch.object(
            subprocess, "run", side_effect=subprocess.TimeoutExpired("tix", 30)
        ):
            with self.assertRaisesRegex(wake.history.Gap, "read_failed"):
                wake.history.cli("status", "a")

    def test_skip_generated_work(self):
        self.assertEqual(
            wake.scheduled_tasks(
                [
                    dict(id="a", title="normal"),
                    dict(id="b", title="[tix-retrospective] Improve tix status help"),
                ]
            ),
            ["a"],
        )

    def test_report_tracks_scheduled_and_manual_separately(self):
        self.tick(lookback=42)
        self.now += 1
        self.tick(tickets=("a",))
        state = json.loads((self.root / "progress.json").read_text())
        self.assertEqual(state["scheduled_last"]["lookback"], 42)
        self.assertEqual(state["scheduled_last"]["checked"], self.now - 1)
