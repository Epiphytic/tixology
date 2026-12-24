import json
import subprocess
import sys
import unittest
from pathlib import Path


class Inventory(unittest.TestCase):
    def test_pinned_plan(self):
        command = [sys.executable, str(Path(__file__).with_name("inventory.py"))]
        data = subprocess.check_output(command)
        self.assertEqual(data, subprocess.check_output(command))
        plan = json.loads(data)
        self.assertEqual(len(plan["workflows"]), 8)
        jobs = plan["jobs"]
        self.assertEqual(len(jobs), 16)
        self.assertEqual(len(jobs["release/build"]["rows"]), 4)
        self.assertEqual(len(jobs["release-checks/codex-native"]["rows"]), 3)
        self.assertEqual(jobs["release/checks"]["calls"], "phase-checks")
        self.assertIn("rust-cache", plan["actions"])
        self.assertIn(".github/scripts/publish.sh", plan["inputs"])
        for name, job in jobs.items():
            self.assertTrue(job["target"], name)
            self.assertTrue(job["rows"], name)
            self.assertIn("permissions", job)
