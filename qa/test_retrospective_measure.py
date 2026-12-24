from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "integrations/native-pool")
)
import retrospective_measure as measure
import retrospective_history as history


class Measure(unittest.TestCase):
    def setUp(self):
        self.fix = dict(
            ticket="fix",
            problem="status/retry",
            pr=645,
            review="review-1",
            before="1.0.0",
            version="1.1.0",
            adopted_us=20000000,
            deployment="deploy-1",
            workload="build",
            attempts=[],
        )
        self.events = []
        for i in range(6):
            attempt = history.digest(["run", i])
            before = i < 3
            self.fix["attempts"].append(
                dict(
                    task="task",
                    attempt=attempt,
                    workload="build",
                    command_capture=True,
                    collector="2",
                    version="1.0.0" if before else "1.1.0",
                    tokens=100 if before else 50,
                    interventions=int(before),
                )
            )
            start = (i * 3 + 1 + (0 if before else 12)) * 1000000
            for j, kind in enumerate(
                ["run_start", "command_execution", "command_execution", "run_end"]
            ):
                if not before and j == 2:
                    continue
                self.events.append(
                    dict(
                        source="actions",
                        kind=kind,
                        attempt=attempt,
                        ref=history.digest([i, j]),
                        operation="status",
                        outcome="failed" if before and j in (1, 2) else "success",
                        time_us=start + (j * 500000 if before else j * 200000),
                    )
                )
        self.snapshot = dict(task="task", events=self.events, gaps=[])
        self.batch = dict(batch="b" * 64, model_calls=2, report=dict(findings=[]))
        self.route = []
        self.pr = dict(merge="c" * 40, merged_us=12000000)

    def run_report(self):
        return measure.measure(
            [self.fix],
            [self.snapshot],
            [self.batch, self.batch],
            lambda n: self.pr,
            lambda *args: self.route.append(args) or [{"action": "review"}],
        )

    def test_rates(self):
        data = self.run_report()
        self.assertEqual(data["cost"]["calls"], 2)
        self.assertIsNone(data["cost"]["tokens"])
        result = data["results"][0]
        self.assertEqual(result["merge"], self.pr["merge"])
        self.assertEqual(result["eligible"], {"before": 3, "after": 3})
        for key, value in dict(
            failures=2, commands=1, interventions=1, elapsed_ms=900, tokens=50
        ).items():
            row = result["metrics"][key]
            self.assertEqual(row["outcome"], "measured_reduction")
            self.assertEqual(row["difference_per_attempt"], value)
            self.assertEqual(row["after"]["n"], 3)
        self.assertEqual(data["net_tokens"], None)
        self.assertFalse(self.route)

    def test_missing_usage(self):
        self.fix["attempts"][3].pop("tokens")
        data = self.run_report()
        row = data["results"][0]["metrics"]["tokens"]
        self.assertEqual(row["after"]["n"], 2)
        self.assertEqual(row["outcome"], "insufficient_data")
        self.assertIsNone(row["difference_per_attempt"])

    def test_adoption(self):
        self.fix["adopted_us"] = None
        result = self.run_report()["results"][0]
        self.assertEqual(result["status"], "awaiting_adoption")
        self.assertFalse(result["metrics"])
        self.fix["adopted_us"] = 24000000
        result = self.run_report()["results"][0]
        self.assertEqual(result["eligible"]["after"], 2)
        self.assertEqual(result["metrics"]["commands"]["outcome"], "insufficient_data")

    def test_mixed_versions_and_workloads(self):
        self.fix["attempts"][3]["version"] = "1.0.0"
        self.fix["attempts"][4]["workload"] = "test"
        result = self.run_report()["results"][0]
        self.assertEqual(result["eligible"]["after"], 1)
        self.assertEqual(sum(result["excluded"].values()), 2)

    def test_partial_estimate_and_cost(self):
        self.fix["attempts"][3].pop("tokens")
        self.fix["attempts"].append(
            dict(self.fix["attempts"][4], attempt=history.digest("extra"))
        )
        self.events.extend(
            [
                dict(e, attempt=history.digest("extra"), ref=history.digest(e["ref"]))
                for e in self.events
                if e["attempt"] == self.fix["attempts"][4]["attempt"]
            ]
        )
        self.batch["review_tokens"] = 20
        result = self.run_report()
        self.assertEqual(
            result["results"][0]["metrics"]["tokens"]["outcome"], "estimate"
        )
        self.assertIsNone(result["net_tokens"])

    def test_no_double_credit(self):
        self.fix["attempts"].append(self.fix["attempts"][0])
        with self.assertRaises(ValueError):
            self.run_report()

    def test_action_gap(self):
        self.snapshot["gaps"] = ["actions:coverage_gap"]
        self.assertEqual(self.run_report()["results"][0]["eligible"]["after"], 0)

    def test_regression_and_persistence(self):
        for e in self.events:
            if e["kind"] == "command_execution":
                e["outcome"] = "failed" if e["time_us"] >= 20000000 else "success"
        self.events.extend(
            [
                dict(e, ref=history.digest(e["ref"]), time_us=e["time_us"] + 1)
                for e in self.events
                if e["kind"] == "command_execution" and e["outcome"] == "failed"
            ]
        )
        refs = [
            dict(
                task="task",
                ref=e["ref"],
                role="repeat" if e["time_us"] % 2 else "first",
            )
            for e in self.events
            if e["kind"] == "command_execution" and e["outcome"] == "failed"
        ]
        self.batch["report"]["findings"] = [
            dict(
                operation="status",
                category="retry",
                cause="harness",
                confidence="medium",
                competing=[],
                evidence=refs,
            )
        ]
        result = self.run_report()["results"][0]
        self.assertEqual(result["metrics"]["failures"]["outcome"], "regression")
        self.assertEqual(result["metrics"]["commands"]["outcome"], "no_improvement")
        self.assertEqual(len(self.route), 1)
        self.assertEqual(
            self.route[0][1],
            {"status/retry": {"target": "fix", "fixed_at_us": 20000000}},
        )

    def test_mixed_review_spend(self):
        self.batch["review_tokens"] = 20
        self.assertEqual(self.run_report()["net_tokens"], 130)
        self.fix["attempts"][4]["tokens"] = 500
        self.assertEqual(self.run_report()["net_tokens"], -320)

    def test_open_target(self):
        import test_retrospective_findings as fixture

        f = fixture.Findings()
        f.setUp()
        self.assertEqual(
            f.file(policy={"status/help": {"target": "old", "fixed_at_us": 9}})[
                "action"
            ],
            "review",
        )
        self.assertFalse(f.calls)

    def test_local_exit_and_missing_commands(self):
        attempt = self.fix["attempts"][4]
        end = next(
            e
            for e in self.events
            if e["attempt"] == attempt["attempt"] and e["kind"] == "run_end"
        )
        self.events.remove(end)
        attempt.update(
            local_end_us=end["time_us"], local_outcome="success", command_capture=False
        )
        result = self.run_report()["results"][0]
        self.assertEqual(result["ends"]["local"], 1)
        self.assertEqual(result["metrics"]["commands"]["after"]["n"], 2)
        self.assertEqual(result["metrics"]["elapsed_ms"]["after"]["n"], 3)

    def test_generic_tix_and_comment_only(self):
        self.events[1]["operation"] = "tix"
        result = self.run_report()["results"][0]
        self.assertEqual(result["metrics"]["failures"]["before"]["n"], 2)
        self.fix["problem"] = "status/help"
        self.assertEqual(self.run_report()["results"][0]["symptoms"], "unmeasured")

    def test_no_duplicate_or_conflicting_charge(self):
        alt = deepcopy(self.batch)
        alt["model_calls"] = 3
        with self.assertRaises(ValueError):
            measure.measure(
                [self.fix],
                [self.snapshot],
                [self.batch, alt],
                lambda _: self.pr,
                self.fail,
            )

    def test_comment_attribution_and_scope(self):
        self.fix["problem"] = "status/help"
        claim = history.digest("claim")
        self.fix["attempts"][3]["claim"] = claim
        e = dict(
            kind="comment",
            source="comments",
            attempt=claim,
            time_us=22100000,
            ref="f" * 64,
            signals=["help"],
            operation="status",
        )
        self.events.append(e)
        row = dict(
            operation="status",
            category="help",
            evidence=[dict(task="task", ref=e["ref"], role="report")],
        )
        self.batch["report"]["findings"] = [row, dict(row, category="steps")]
        self.run_report()
        self.assertEqual(self.route[0][0][0]["report"]["findings"], [row])

    def test_real_preview_uses_existing_writer(self):
        from unittest.mock import patch

        with patch.object(measure.filing, "process", return_value=[]) as send:
            measure.preview([], {}, "parent", self.fail, self.fail)
        self.assertFalse(send.call_args.kwargs["apply"])

    def test_excluded_usage(self):
        self.batch["review_tokens"] = 20
        self.fix["attempts"].append(
            dict(self.fix["attempts"][-1], attempt="d" * 64, tokens=1000000)
        )
        data = self.run_report()
        self.assertIsNone(data["net_tokens"])
        self.assertEqual(data["results"][0]["metrics"]["tokens"]["outcome"], "estimate")

    def test_generic_operations(self):
        for problem in ("harness/steps", "tix/help"):
            self.fix["problem"] = problem
            metrics = self.run_report()["results"][0]["metrics"]
            for key in ("commands", "failures"):
                self.assertEqual(metrics[key]["after"]["n"], 0)

    def test_preview_gap(self):
        from unittest.mock import patch

        with patch.object(measure, "reroute", side_effect=history.Gap("comments")):
            result = self.run_report()["results"][0]
        self.assertEqual(result["follow_up"][0]["action"], "unavailable")
        self.assertEqual(result["status"], "compared")

    def test_missing_version(self):
        self.batch["review_tokens"] = 20
        original = self.fix["attempts"][-1]
        extra = dict(original, attempt=history.digest("unknown"), tokens=1000000)
        extra.pop("version")
        self.fix["attempts"].append(extra)
        self.events.extend(
            [
                dict(e, attempt=extra["attempt"], ref=history.digest(e["ref"]))
                for e in self.events
                if e["attempt"] == original["attempt"]
            ]
        )
        data = self.run_report()
        self.assertIsNone(data["net_tokens"])
        self.assertEqual(data["results"][0]["metrics"]["tokens"]["outcome"], "estimate")
