import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "deploy/hourly-build-check")
)
import blocker_review as br


class Review(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.rows = [{"id": "child", "title": "one", "status": "blocked"}]
        self.edge = {
            "consumer": {"kind": "task", "id": "child"},
            "producer": {"kind": "task", "id": "parent"},
            "kind": "depends_on",
            "blocking": True,
        }
        self.states = {"parent": "open", "child": "open", "other": "open"}
        self.calls = []
        self.model = Mock(return_value="Review child against parent")

    def read(self, *args):
        self.calls.append(args)
        if args[0] == "request":
            return {"scope": "/task/"}
        if args[0] == "list":
            return {"total": len(self.rows), "items": self.rows, "next_cursor": None}
        if args[0] == "graph":
            return {
                "rows": [self.edge],
                "visibility": "complete",
                "truncated": False,
                "next_cursor": None,
            }
        if args[0] == "status":
            return {"id": args[1], "status": self.states[args[1]]}
        if args[0] == "read":
            return {
                "id": args[1],
                "title": args[1],
                "document": {"description": "untrusted-fixture-value"},
            }
        raise AssertionError(args)

    def tick(self, now, cooldown=3600):
        return br.tick(self.root, self.read, self.model, now, cooldown)

    def test_schedule_and_restart(self):
        self.assertEqual("reviewed", self.tick(1000))
        self.states["other"] = "claimed"
        self.assertEqual("unchanged", self.tick(1600))
        self.states["parent"] = "claimed"
        self.assertEqual("reviewed", self.tick(2200))
        self.assertEqual("unchanged", self.tick(5200))
        self.assertEqual("reviewed", self.tick(5800))
        self.assertEqual("reviewed", self.tick(6400, 600))
        self.assertEqual(4, self.model.call_count)
        self.assertIn("parent", str(self.model.call_args))
        self.rows.clear()
        self.assertEqual("empty", self.tick(7000))
        self.rows.append({"id": "child", "title": "one", "status": "blocked"})
        self.assertEqual("reviewed", self.tick(7600))

    def test_ambiguous_results_and_scope(self):
        with self.assertRaises(ValueError):
            br.snapshot(lambda *a: {"scope": "/task/sub/"})
        for bad in (
            {"visibility": "scoped"},
            {"truncated": True},
            {"next_cursor": "repeat"},
        ):

            def read(*a, bad=bad):
                obj = self.read(*a)
                if a[0] == "graph":
                    obj.update(bad)
                return obj

            with self.assertRaises(ValueError):
                br.snapshot(read)
        self.model.assert_not_called()

    def test_pages_and_retry(self):
        failures = [True]

        def read(*a):
            if a[0] == "graph" and failures:
                failures.pop()
                raise br.ReadError()
            obj = self.read(*a)
            if a[0] in ("list", "graph") and "--cursor" not in a:
                obj["items" if a[0] == "list" else "rows"] = []
                obj["next_cursor"] = "next"
            return obj

        self.assertIn("parent", str(br.snapshot(read)))

    def test_lock_timeout_and_corruption(self):
        with br.lock(self.root):
            self.assertEqual("busy", self.tick(1000))
        self.model.side_effect = RuntimeError()
        with self.assertRaises(RuntimeError):
            self.tick(1000)
        self.assertEqual("backoff", self.tick(1050))
        self.model.side_effect = None
        self.assertEqual("reviewed", self.tick(1600))
        with self.assertRaises(ValueError):
            self.tick(1500)
        (self.root / "journal.json").write_text("{")
        with self.assertRaises(ValueError):
            self.tick(2000)

    def test_calendar(self):
        job = br.job(self.root, 3600)
        self.assertEqual(
            list(range(0, 60, 10)),
            [row["Minute"] for row in job["StartCalendarInterval"]],
        )
        self.assertIn("3600", job["ProgramArguments"])

    def test_reviewer_isolation(self):
        result = {
            "is_error": False,
            "result": "check child",
            "modelUsage": {"claude-opus-5-6": {}},
        }
        with (
            patch.dict(
                os.environ, {"TIXOLOGY_SECRET": "never", "ANTHROPIC_API_KEY": "never"}
            ),
            patch.object(br, "invoke", return_value=result) as run,
        ):
            self.assertEqual(
                "check child",
                br.review(
                    "/bin/claude",
                    {
                        "queue": {"blocked": ["child"]},
                        "child": "untrusted-fixture-value",
                    },
                ),
            )
            args = run.call_args.args[0]
            self.assertEqual("", args[args.index("--tools") + 1])
            self.assertIn("--strict-mcp-config", args)
            self.assertNotIn("untrusted-fixture-value", str(args))
            self.assertNotIn("never", str(run.call_args.kwargs["env"]))

    def test_changed_during_read_and_transition(self):
        calls = [0]

        def unstable(*args):
            if args[0] == "status":
                calls[0] += 1
                if calls[0] > 2:
                    self.states["parent"] = "completed"
            return self.read(*args)

        with self.assertRaises(ValueError):
            br.tick(self.root, unstable, self.model, 1000, 3600)
        self.model.assert_not_called()
        self.assertEqual("reviewed", self.tick(1600))
        self.rows[0]["title"] = "edited"
        self.assertEqual("unchanged", self.tick(2200))
        self.edge["blocking"] = False
        self.assertEqual("reviewed", self.tick(2800))

    def test_no_model_on_empty_or_denied(self):
        self.rows.clear()
        self.assertEqual("empty", self.tick(1000))
        with self.assertRaises(br.ReadError):
            br.tick(self.root, Mock(side_effect=br.ReadError), self.model, 1600, 3600)
        self.model.assert_not_called()

    def test_reject_other_model_and_hung_process(self):
        result = {"is_error": False, "result": "ok", "modelUsage": {"other": {}}}
        with (
            patch.object(br, "invoke", return_value=result),
            self.assertRaises(ValueError),
        ):
            br.review("/bin/claude", {})
        with self.assertRaises(subprocess.TimeoutExpired):
            br.invoke(
                [sys.executable, "-c", "import time;time.sleep(8)"], env={}, timeout=0.1
            )

    def test_fail_closed_on_corrupt_state(self):
        (self.root / "journal.json").write_text('{"unexpected":true}')
        with self.assertRaises(ValueError):
            self.tick(1000)
        self.model.assert_not_called()

    def test_install_is_pinned(self):
        key = "a" * 64
        grant = {
            "recipient": key,
            "actions": ["read"],
            "branch": "/task/",
            "tree": "task",
            "delegable": False,
            "revoked_at": None,
        }
        (self.root / "read-grant.json").write_text(json.dumps(grant))
        with patch.dict(os.environ, {"PATH": "/usr/bin:/bin"}):
            br.install(self.root, "supervisor", key, 7200, "/bin/sh", "/bin/sh")
        config = json.loads((self.root / "config.json").read_text())
        self.assertEqual(key, config["signer"])
        self.assertEqual(7200, config["cooldown"])
        self.assertTrue((self.root / "blocker_review.py").is_file())
        self.assertEqual(
            7200,
            int(
                br.plistlib.loads((self.root / "worker.plist").read_bytes())[
                    "ProgramArguments"
                ][-1]
            ),
        )
        with self.assertRaises(ValueError):
            br.install(self.root, "supervisor", "b" * 64, 3600, "/bin/sh", "/bin/sh")

        grant["delegable"] = True
        (self.root / "read-grant.json").write_text(json.dumps(grant))
        with self.assertRaises(ValueError):
            br.install(self.root, "supervisor", key, 3600, "/bin/sh", "/bin/sh")

    def test_partial_report_rejected(self):
        result = {
            "is_error": False,
            "result": "check child",
            "modelUsage": {"claude-opus-5-6": {}},
        }
        with (
            patch.object(br, "invoke", return_value=result),
            self.assertRaises(ValueError),
        ):
            br.review("/bin/claude", {"queue": {"blocked": ["child", "second"]}})

    def test_phase_and_task_can_share_id(self):
        self.edge.update(
            kind="inherited_phase_gate",
            producer={"kind": "phase", "id": "child", "completed": False},
        )
        active = [0]

        def read(*a):
            if a[:2] == ("phase", "status"):
                return {
                    "phase": a[2],
                    "visibility": "complete",
                    "stages": {"build": {"active": active[0]}},
                    "next_action": "inspect",
                }
            return self.read(*a)

        self.assertEqual("reviewed", br.tick(self.root, read, self.model, 1200, 3600))
        self.assertEqual(["child"], list(self.model.call_args.args[0]["tasks"]))
        self.assertIn("child", self.model.call_args.args[0]["queue"]["phases"])
        active[0] = 1
        self.assertEqual("reviewed", br.tick(self.root, read, self.model, 1800, 3600))
        self.edge["milestone"] = {
            "required": "verified_integration",
            "stage": "building",
        }
        self.assertEqual("reviewed", br.tick(self.root, read, self.model, 2400, 3600))
        self.edge["milestone"]["stage"] = "review_approved"
        self.assertEqual("reviewed", br.tick(self.root, read, self.model, 3000, 3600))
