import sys
import unittest
from pathlib import Path

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "integrations/native-pool")
)
import retrospective_findings as filing
import retrospective_history as history
import retrospective_review as review


def example(task, time=10):
    return dict(
        task=task,
        gaps=[],
        events=[
            dict(
                ref=history.digest(task),
                kind="comment",
                signals=["help"],
                operation="status",
                time_us=time,
            )
        ],
    )


def batch(*examples):
    groups, gaps = review.candidates(examples)
    rows = [review.summarize(k, groups[k], gaps) for k in sorted(groups)]
    return dict(
        batch=history.digest(rows),
        report=dict(
            findings=[
                dict(
                    r,
                    cause="harness",
                    confidence="medium",
                    fix=review.FIX[r["category"]],
                )
                for r in rows
            ]
        ),
    )


class Findings(unittest.TestCase):
    def setUp(self):
        self.a, self.b = example("a"), example("b")
        self.data = batch(self.a, self.b)
        self.index = {
            k: dict(
                id=k, status="open", title=k, path="/task/root/" + k + "/", version=1
            )
            for k in ("a", "b", "old")
        }
        self.docs = {}
        self.calls = []

    def read(self, *args):
        if args[0] == "list":
            self.assertIn("--include-completed", args)
            items = list(self.index.values())
            return dict(
                items=items[:1] if "--cursor" not in args else items[1:],
                total=len(items),
                next_cursor=None if "--cursor" in args else "second",
            )
        if args[0] == "show":
            if args[1] == "root":
                return dict(path="/task/root/", version=1, id="root", document={})
            return dict(self.index[args[1]], document=self.docs.get(args[1], {}))
        if args[0] == "comments":
            return dict(
                updates=[dict(comment=getattr(self, "attachment", ""))],
                next_cursor=None,
            )
        self.assertEqual(args[0], "add")
        self.calls.append(args)
        return dict(
            mode="attach" if "--attach" in args else "create",
            id="old" if "--attach" in args else "new",
        )

    def file(self, **kw):
        return filing.process(
            self.data,
            "root",
            self.read,
            lambda key: {"a": self.a, "b": self.b}[key],
            **kw
        )[0]

    def test_preview_thresholds_and_payload(self):
        self.assertEqual(self.file(minimum=3)["action"], "below-threshold")
        self.assertEqual(self.file(confidence="high")["action"], "below-threshold")
        self.assertFalse(self.calls)
        self.assertEqual(self.file()["action"], "create")
        self.assertIn("--dry-run", self.calls[-1])
        body = self.calls[-1][self.calls[-1].index("--description") + 1]
        for term in (
            self.data["batch"],
            history.digest("a"),
            "Reproduce",
            "Impact",
            "Baseline",
            "Acceptance",
            review.FIX["help"],
        ):
            self.assertIn(term, body)

    def test_match_reject_regression(self):
        self.index["old"]["title"] = "Missing help for tix status"
        self.assertEqual(self.file()["action"], "review")
        self.assertFalse(self.calls)
        policy = {"status/help": {"target": "old"}}
        self.assertEqual(self.file(policy=policy)["action"], "attach")
        self.index["old"]["status"] = "completed"
        self.assertEqual(self.file(policy=policy)["action"], "review")
        policy["status/help"]["fixed_at_us"] = 11
        self.assertEqual(self.file(policy=policy)["action"], "historical")
        policy["status/help"]["fixed_at_us"] = 9
        self.assertEqual(self.file(policy=policy)["action"], "regression")
        result = self.file(policy={"status/help": {"reject": "intentional"}})
        self.assertEqual(result["reason"], "intentional")

    def test_scope_fabricated_and_noise(self):
        self.index["a"]["path"] = "/task/other/a/"
        with self.assertRaises(ValueError):
            self.file(apply=True)
        self.index["a"]["path"] = "/task/root/a/"
        self.a["events"][0]["ref"] = "a" * 64
        with self.assertRaises(ValueError):
            self.file(apply=True)
        self.assertFalse(self.calls)
        self.assertTrue(
            history.friction("[tix-retrospective] tix status incomplete help")
        )
        self.assertFalse(
            history.friction(
                "[tix-retrospective] Improve tix status help\n\nObservation set "
                + "a" * 64
                + "\nReview batches "
                + "b" * 64
                + "\nSource observations incomplete help"
            )
        )

    def test_replay(self):
        self.file(apply=True)
        title = self.calls[-1][1]
        body = self.calls[-1][self.calls[-1].index("--description") + 1]
        self.index["old"]["title"] = title
        self.docs["old"] = dict(description=body)
        self.assertEqual(self.file(apply=True)["action"], "recorded")
        self.assertEqual(len([c for c in self.calls if "--dry-run" not in c]), 1)

    def test_late_correction(self):
        self.a["events"].append(
            dict(
                kind="comment",
                ref="c" * 64,
                signals=["correction"],
                corrects=self.a["events"][0]["ref"],
            )
        )
        with self.assertRaises(ValueError):
            self.file(apply=True)
        self.assertFalse(self.calls)

    def test_cross_batch(self):
        self.data = [batch(self.a), batch(self.b), batch(self.a)]
        self.assertEqual(self.file()["action"], "create")
        self.assertIn(
            batch(self.b)["batch"],
            self.calls[-1][self.calls[-1].index("--description") + 1],
        )

    def test_description_and_ambiguous_titles(self):
        self.docs["old"] = dict(description="Document tix status help")
        self.assertEqual(self.file()["action"], "review")

    def test_suggest_only(self):
        def read(*args):
            if args[0] == "add":
                self.assertIn("--dry-run", args)
                return dict(mode="suggest")
            return self.read(*args)

        with self.assertRaises(ValueError):
            filing.process(
                self.data,
                "root",
                read,
                lambda task: {"a": self.a, "b": self.b}[task],
                apply=True,
            )

    def test_bad_policy(self):
        with self.assertRaises(ValueError):
            self.file(policy={"status/help": {"rejected": "by design"}})

    def test_replay_attachment(self):
        policy = {"status/help": {"target": "old"}}
        self.file(policy=policy)
        args = self.calls[-1]
        self.attachment = args[1] + "\n\n" + args[args.index("--description") + 1]
        self.data["batch"] = "e" * 64
        self.assertEqual(self.file(policy=policy)["action"], "recorded")

    def test_marked_source_is_excluded(self):
        self.index["a"]["title"] = "[tix-retrospective] Improve tix status help"
        self.assertEqual(self.file()["action"], "below-threshold")
        self.assertFalse(self.calls)

    def test_distinct(self):
        self.index["old"]["title"] = "Status page docs cleanup"
        self.assertEqual(
            self.file(policy={"status/help": {"distinct": True}})["action"], "create"
        )

    def test_overlapping_confidence(self):
        older = batch(self.a)
        older["report"]["findings"][0]["confidence"] = "low"
        self.data = [older, self.data]
        self.assertEqual(self.file()["action"], "create")

    def test_regression_needs_post_fix_repeats(self):
        for s, t in [(self.a, 15), (self.b, 5)]:
            s["events"] = [
                dict(
                    kind="command_execution",
                    operation="status",
                    outcome=outcome,
                    time_us=at,
                    attempt="run",
                    ref=history.digest([s["task"], at]),
                )
                for at, outcome in [(1, "failed"), (t, "failed"), (20, "success")]
            ]
        self.data = batch(self.a, self.b)
        self.index["old"]["status"] = "completed"
        self.assertEqual(
            self.file(policy={"status/retry": {"target": "old", "fixed_at_us": 10}})[
                "action"
            ],
            "review",
        )
