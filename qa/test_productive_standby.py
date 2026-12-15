"""Exercise the supervisor's observation clock without running any worker."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"))
import role_standby as standby


class OperatorSession(unittest.TestCase):
    def test_linux_has_no_macos_only_prompt_flag(self):
        with patch.object(standby.sys, "platform", "linux"), patch.dict(standby.os.environ, {}, clear=True), \
                patch.object(standby.sys.stdin, "isatty", return_value=False), patch.object(standby.os, "execvp") as launch:
            standby.operator_session(False)
            self.assertEqual(launch.call_args.args[1][:4], ["tix", "session", "run", "--"])


class Scaling(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.worker = self.root / "worker"
        self.worker.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=self.worker, check=True)
        self.plan = dict(phase="p", roles=[
            dict(stage="build", signer="a"*64, workspace=str(self.worker)),
            dict(stage="build", signer="b"*64, workspace=str(self.root)),
        ], scaling=dict(window=30))
        self.active = dict(id="work", actor="a"*64, scope=dict(files=["code"]))
        self.calls = []
        def api(*args, **kwargs):
            self.assertEqual(args[:3], ("request", args[1], "/phases/p/schedule" +
                                         ("/scaling" if args[1] == "POST" else "")))
            if args[1] == "GET":
                return dict(scaling=dict(active_scopes=[self.active]))
            self.calls.append(kwargs["body"])
            return dict(at=100, next=104, active=1, productive=0, limit=1, reason="observe")
        mock = patch.object(standby, "read", side_effect=api)
        mock.start()
        self.addCleanup(mock.stop)

    def test_relevant_changes_only_and_reassessment(self):
        monitor = standby.ScalingMonitor(self.plan, self.root)
        (self.worker / "code").write_text("preexisting")
        monitor.tick(0)
        self.assertEqual(self.calls, [dict(window=30, events=[])])
        (self.worker / "other").write_text("unrelated")
        monitor.tick(3)
        self.assertEqual(len(self.calls), 1)
        monitor.tick(4)
        self.assertEqual(self.calls[-1]["events"], [])
        (self.worker / "code").write_text("new")
        monitor.tick(8)
        event, = self.calls[-1]["events"]
        self.assertEqual((event["id"], event["kind"]), ("work", "diff"))
        self.assertRegex(event["digest"], "^[a-f0-9]{64}$")
        monitor.tick(12)
        self.assertEqual(self.calls[-1]["events"], [])
        standby.ScalingMonitor(self.plan, self.root).tick(13)
        self.assertEqual(self.calls[-1]["events"], [])

    def test_claim_change_wakes_before_deadline_and_failures_back_off(self):
        monitor = standby.ScalingMonitor(self.plan, self.root)
        monitor.tick(0)
        (self.root / ("a"*64 + ".claim")).write_text("{}")
        monitor.tick(1)
        self.assertEqual(len(self.calls), 2)
        with patch.object(standby, "read", side_effect=subprocess.TimeoutExpired("tix", 1)) as read:
            monitor.tick(6)
            monitor.tick(6.5)
            self.assertEqual(read.call_count, 1)
            monitor.tick(40)
            self.assertEqual(read.call_count, 2)

    def test_only_new_build_milestones_for_the_current_claim(self):
        self.active.update(start=100)
        marker = self.root / ("a"*64 + ".milestone")
        monitor = standby.ScalingMonitor(self.plan, self.root)
        monitor.tick(0)
        marker.write_text("work 99 log " + "b"*64)
        monitor.tick(4)
        self.assertEqual(self.calls[-1]["events"], [])
        marker.write_text("work 100 log " + "c"*64)
        monitor.tick(8)
        self.assertEqual(self.calls[-1]["events"], [dict(id="work", kind="log", digest="c"*64)])
        monitor.tick(12)
        self.assertEqual(self.calls[-1]["events"], [])
        (self.worker / "code").write_text("new relevant diff")
        monitor.tick(16)
        self.assertEqual(self.calls[-1]["events"][0]["kind"], "diff")
        marker.write_text("work 100 heartbeat " + "d"*64)
        monitor.tick(20)
        self.assertEqual(self.calls[-1]["events"], [])

    def test_incomplete_scope_cannot_block_other_workers(self):
        self.active["scope"] = {"files": [None], "regions": [4]}
        standby.ScalingMonitor(self.plan, self.root).tick(0)
        self.assertEqual(self.calls, [dict(window=30, events=[])])

    def test_missing_workspace_and_missing_scope_do_not_block_the_tick(self):
        self.plan["roles"][0]["workspace"] = str(self.root / "gone")
        monitor = standby.ScalingMonitor(self.plan, self.root)
        monitor.tick(0)
        del self.active["scope"]
        monitor.tick(4)
        self.assertEqual(self.calls, [dict(window=30, events=[])] * 2)

    def test_no_observation_for_escaping_paths_or_symlinks(self):
        outside = self.root / "private"
        outside.write_text("one")
        (self.worker / "code").symlink_to(outside)
        self.active["scope"]["files"].append("../private")
        monitor = standby.ScalingMonitor(self.plan, self.root)
        monitor.tick(0)
        outside.write_text("two")
        monitor.tick(4)
        self.assertEqual(self.calls[-1]["events"], [])


if __name__ == "__main__":
    unittest.main()
