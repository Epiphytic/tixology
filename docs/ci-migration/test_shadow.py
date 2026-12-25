"""Keep qualification manual, read-only and separate from required checks."""
import json
import os
from pathlib import Path
import subprocess
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]


def _resolve_tix_bin():
    candidates = []
    if os.environ.get("TIXOLOGY_TEST_TIX_BIN"):
        candidates.append(Path(os.environ["TIXOLOGY_TEST_TIX_BIN"]))
    if os.environ.get("CARGO_TARGET_DIR"):
        candidates.append(Path(os.environ["CARGO_TARGET_DIR"]) / "debug" / "tix")
    candidates.append(ROOT / "crates" / "cli" / "target" / "debug" / "tix")
    for cand in candidates:
        resolved = cand.resolve()
        if resolved.is_file() and os.access(resolved, os.X_OK):
            return resolved
    raise RuntimeError(f"Could not find executable tix binary in: {[str(c) for c in candidates]}")


class Shadow(unittest.TestCase):
    def test_fleet(self):
        spec = yaml.load((ROOT/".github/workflows/tix-shadow.yml").read_text(), Loader=yaml.BaseLoader)
        self.assertEqual(set(spec["on"]), {"workflow_dispatch"})
        self.assertEqual(spec["on"]["workflow_dispatch"]["inputs"]["head"]["required"], "true")
        self.assertEqual(spec["permissions"], {"contents":"read"})
        self.assertEqual(list(spec["jobs"]), ["qualify"])
        job = spec["jobs"]["qualify"]
        self.assertTrue(job["name"].startswith("Tix shadow "))
        self.assertNotIn("permissions", job)
        self.assertIn("github.ref == 'refs/heads/main'", job["if"])
        guard = job["steps"][0]
        self.assertEqual(guard["env"]["EXPECTED"], "${{ inputs.head }}")
        self.assertIn('test "$EXPECTED" = "$GITHUB_SHA"', guard["run"])
        self.assertEqual(job["runs-on"]["group"], "epiphytic-ci")
        rows = job["strategy"]["matrix"]["include"]
        self.assertCountEqual([r["labels"] for r in rows], [
            ["self-hosted","Linux","X64","bel-ci"],
            ["self-hosted","Linux","ARM64","laptop-ci"],
            ["self-hosted","macOS","ARM64","laptop-ci"]])
        actions = [s for s in job["steps"] if "uses" in s]
        self.assertEqual(len(actions), 1)
        self.assertRegex(actions[0]["uses"], r"^actions/checkout@[a-f0-9]{40}$")
        self.assertEqual(actions[0]["with"], {"ref":"${{ github.sha }}","persist-credentials":"false"})
        script = "\n".join(step.get("run","") for step in job["steps"])
        self.assertNotIn("${{", script)
        self.assertIn("git rev-parse HEAD", script)
        self.assertIn("cargo test --locked --manifest-path crates/agentd/Cargo.toml --test ci_listener", script)
        self.assertIn("qa/ticket_ci_hosts.py --host sqlite", script)
        self.assertIn("unittest discover -s .devcontainer/tix-ci", script)

    def test_inventory_preserves_historical_jobs(self):
        tix = _resolve_tix_bin()
        base_plan = json.loads(
            subprocess.check_output(
                [str(tix), "ci", "migration", "inventory", "--repo-root", str(ROOT)],
                text=True,
            )
        )
        self.assertNotIn("tix-shadow/qualify", base_plan["jobs"])
        head_plan = json.loads(
            subprocess.check_output(
                [str(tix), "ci", "migration", "inventory", "--repo-root", str(ROOT), "--git-ref", "HEAD"],
                text=True,
            )
        )
        self.assertIn("tix-shadow/qualify", head_plan["jobs"])
        self.assertTrue(head_plan["jobs"]["tix-shadow/qualify"]["target"].startswith("05 "))
