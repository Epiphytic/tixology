import json
from pathlib import Path
import sys
import unittest

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "deploy/hourly-build-check")
)
import retrospective_report as report


class Report(unittest.TestCase):
    def setUp(self):
        self.state = dict(
            due=200,
            scheduled_last=dict(
                status="reviewed", checked=100, lookback=60, cadence=100
            ),
            calls=4,
            day=0,
        )
        self.batch = dict(
            batch="b" * 64,
            checked=100,
            cutoff=90,
            lookback=60,
            lane="scheduled",
            coverage={"a": [], "b": ["secret"]},
            model_calls=3,
            eligible=1,
            report=dict(
                findings=[
                    dict(
                        operation="status",
                        category="syntax",
                        cause="harness",
                        confidence="high",
                        competing=[],
                        evidence=[
                            dict(
                                task="a", ref="a" * 64, role="signal", comment="secret"
                            )
                        ],
                    )
                ],
                excluded=[],
            ),
        )
        self.ledger = dict(
            review_tokens={"b" * 64: 24},
            decisions={
                "status/syntax": dict(
                    ticket="improve", action="duplicate", batches=["b" * 64]
                )
            },
        )
        self.reads = []

    def read(self, *args):
        self.reads.append(args)
        if args[0] == "list":
            return dict(items=[dict(id="a")], next_cursor=None)
        return dict(id=args[1], status="completed", title="secret")

    def run_report(self, now=110, **kwargs):
        return report.build(
            self.state, [self.batch], self.ledger, self.read, {}, now, **kwargs
        )

    def test_totals(self):
        data = self.run_report()
        self.assertEqual(data["cost"], dict(batches=1, calls=3, tokens=24))
        self.assertEqual(data["batches"][0]["window"], [30, 90])
        self.assertEqual(data["batches"][0]["skipped"], 1)
        self.assertEqual(data["findings"][0]["action"], "duplicate")
        self.assertEqual(data["findings"][0]["ticket"], "improve")
        self.assertNotIn("secret", json.dumps(data) + report.render(data))
        self.assertIn("status/syntax", report.render(data))

    def test_filters(self):
        self.assertFalse(self.run_report(since=101)["findings"])
        self.assertFalse(self.run_report(until=100)["findings"])
        data = self.run_report(phase="hr")
        self.assertIsNone(data["cost"]["tokens"])
        self.assertIsNone(data["cost"]["calls"])
        self.assertEqual(data["batches"][0]["tasks"], ["a"])

    def test_empty_and_stalled(self):
        self.batch["report"]["findings"] = []
        self.assertEqual(self.run_report()["result"], "no_findings")
        self.assertEqual(self.run_report(301)["health"], "stalled")
        self.state["scheduled_last"]["status"] = "failed"
        self.assertEqual(self.run_report()["health"], "failed")

    def test_recheck(self):
        with self.assertRaises(ValueError):
            report.build(
                self.state,
                [self.batch],
                self.ledger,
                lambda *args: dict(id="wrong"),
                {},
                110,
            )

    def test_adoption(self):
        from unittest.mock import patch

        self.ledger["decisions"] = {}
        self.ledger["fixes"] = [
            dict(
                problem="status/syntax",
                ticket="improve",
                pr=1,
                review="secret",
                before="1.0.0",
                version="1.1.0",
                adopted_us=None,
                deployment=None,
                workload="secret",
                attempts=[],
            )
        ]
        with patch.object(
            report.measure,
            "pull_request",
            return_value=dict(merge="c" * 40, merged_us=100),
        ):
            data = self.run_report()
        self.assertEqual(data["fixes"][0]["status"], "awaiting_adoption")
        self.assertIn("releases/tag/v1.1.0", report.render(data))
        self.assertNotIn("secret", json.dumps(data))
        self.assertIsNone(data["net_tokens"])

    def test_overlap_and_rejection(self):
        from copy import deepcopy

        other = deepcopy(self.batch)
        other["batch"] = "c" * 64
        refs = other["report"]["findings"][0]["evidence"]
        refs.append(dict(refs[0], ref="f" * 64))
        data = report.build(
            self.state, [self.batch, other], self.ledger, self.read, {}, 110
        )
        self.assertEqual(sum(len(f["evidence"]) for f in data["findings"]), 2)
        self.assertEqual(
            {f["action"] for f in data["findings"]}, {"duplicate", "unresolved"}
        )
        self.assertEqual(data["cost"]["calls"], 6)
        self.assertIsNone(data["cost"]["tokens"])

    def test_private_failure(self):
        import tempfile
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report.supervisor.save(root / "report.json", dict(secret=True))
            with patch.object(report, "load", side_effect=ValueError("secret")):
                with self.assertRaises(ValueError):
                    report.publish(root, None, True)
            self.assertEqual(
                json.loads((root / "report.json").read_text()),
                {"error": "report unavailable"},
            )
            self.assertEqual((root / "report.json").stat().st_mode & 0o777, 0o600)
            spec = report.job(root, [])
            self.assertEqual(spec["StartCalendarInterval"], dict(Minute=5))
            self.assertIn("--publish", spec["ProgramArguments"])

    def test_measured_net_and_regression(self):
        from unittest.mock import patch
        from test_retrospective_measure import Measure

        fixture = Measure()
        fixture.setUp()
        fixture.fix["attempts"][3]["tokens"] = 300
        self.batch["report"]["findings"][0]["category"] = "retry"
        self.ledger["fixes"] = [fixture.fix]
        with patch.object(
            report.measure, "pull_request", return_value=fixture.pr
        ), patch.object(report.filing, "snapshot", return_value=fixture.snapshot):
            data = self.run_report()
        self.assertEqual(data["net_tokens"], -124)
        self.assertEqual(data["fixes"][0]["metrics"]["tokens"]["outcome"], "regression")
        self.assertTrue(all(cmd[0] == "status" for cmd in self.reads))

    def test_unavailable_pr(self):
        from unittest.mock import patch

        self.ledger["decisions"] = {}
        self.ledger["fixes"] = [
            dict(ticket="improve", pr=1, problem="status/syntax", attempts=[])
        ]
        with patch.object(report.measure, "pull_request", side_effect=OSError()):
            self.assertEqual(
                self.run_report()["fixes"][0]["status"], "merge_unavailable"
            )

    def test_empty_success_and_errors(self):
        self.state["scheduled_last"].update(
            status="empty", scanned=2, eligible=0, coverage={"a": [], "b": ["secret"]}
        )
        self.state["scheduled_success"] = 100
        data = report.build(self.state, [], {}, self.read, {}, 110)
        self.assertEqual(data["last_success"], 100)
        self.assertEqual(data["result"], "no_findings")
        self.assertEqual(data["last_scan"]["skipped"], 2)
        self.assertEqual(data["last_scan"]["gap_count"], 1)
        self.assertNotIn("secret", json.dumps(data))

    def test_read_real_batch_and_revoke(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        import retrospective_wake as wake
        import tempfile

        args = SimpleNamespace(ledger=None, since=0, until=None, phase=None)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report.supervisor.save(
                root / "config.json",
                dict(signer="a" * 64, tix="tix", profile="private"),
            )
            scope = dict(
                origin=report.supervisor.ORIGIN,
                project=report.supervisor.PROJECT,
                public_key="a" * 64,
            )
            state = root / "retrospectives" / report.history.digest(scope)
            state.mkdir(parents=True, mode=0o700)
            event = dict(
                time_us=100000000,
                kind="comment",
                operation="status",
                signals=["syntax"],
                ref="a" * 64,
            )
            snapshot = dict(task="a", status="completed", events=[event], gaps=[])
            wake.tick(
                state,
                100,
                lambda *a: ([snapshot], None),
                lambda prompt: json.dumps(
                    [dict(id=0, cause="harness", confidence="high")]
                ),
            )
            with patch.object(report.supervisor, "reader", return_value=self.read):
                data = report.publish(root, args, True)
            self.assertEqual(data["findings"][0]["problem"], "status/syntax")
            self.assertEqual(data["last_success"], 100)
            with patch.object(report.supervisor, "reader", side_effect=ValueError()):
                with self.assertRaises(ValueError):
                    report.publish(root, args, True)
            self.assertEqual(
                json.loads((root / "report.json").read_text()),
                {"error": "report unavailable"},
            )

    def test_multiple_fixes_outlive_findings(self):
        from unittest.mock import patch

        self.ledger["decisions"] = {}
        fix = dict(
            problem="status/syntax",
            ticket="first",
            pr=1,
            review="x",
            before="1.0.0",
            version="1.1.0",
            adopted_us=None,
            deployment=None,
            workload="x",
            attempts=[],
        )
        self.ledger["fixes"] = [fix, dict(fix, pr=2, ticket="second")]
        with patch.object(
            report.measure,
            "pull_request",
            return_value=dict(merge="c" * 40, merged_us=100),
        ):
            self.assertEqual(len(self.run_report(since=101)["fixes"]), 2)
            self.assertEqual(self.run_report()["findings"][0]["ticket"], "second")
            self.ledger["fixes"][1]["attempts"] = [dict(task="b")]
            result = self.run_report(phase="hr")
            self.assertEqual(result["findings"][0]["ticket"], "second")
            self.assertTrue(result["partial"])
            self.assertEqual(len(result["fixes"]), 1)

    def test_history_reader_preserves_gaps(self):
        from unittest.mock import patch

        with patch.object(
            report.history, "cli", side_effect=report.history.Gap("archived")
        ):
            with self.assertRaises(report.history.Gap):
                report.history_reader(dict(tix="tix", profile="private"))(
                    "actions", "list", "a"
                )
        with patch.object(report.time, "monotonic", side_effect=[0, 271]):
            with self.assertRaises(report.history.Gap):
                report.history_reader(dict(tix="tix", profile="private"))("status", "a")
