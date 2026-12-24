import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("convert.py").resolve()
SAMPLE = """on: push
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: cargo test --frozen
"""


class Conversion(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.repo = self.base / "repo"
        self.flow = self.repo / ".github/workflows/check.yml"
        self.flow.parent.mkdir(parents=True)
        self.flow.write_text(SAMPLE)
        self.out = self.base / "candidate"

    def call(self, *args, ok=True):
        result = subprocess.run([sys.executable, "-I", "-B", SCRIPT, self.repo, *args],
                                cwd=self.base, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0 if ok else 2, result.stderr)
        self.assertNotIn("CANARY", result.stdout + result.stderr)
        return json.loads(result.stdout) if ok else None

    def test_profile_and_review(self):
        preview = self.call()
        self.assertFalse(self.out.exists())
        (self.repo / "Cargo.lock").write_text("input")
        profile = dict(version=1, platform="linux/amd64", tools={"cargo": "1.92.0"},
                       image="example/ci@sha256:" + "a"*64, inputs=["Cargo.lock"],
                       fixtures=[], fetch_refs=[], checks=[dict(check_id="unit", version="1",
                       argv=["cargo", "test", "--frozen"], timeout=800, cwd=".")])
        config = self.base / "policy.json"
        config.write_text(json.dumps(dict(source=preview["source"], profiles={"j0r0": profile})))
        args = ["--policy", config, "--out", self.out]
        plan = self.call(*args)
        self.assertEqual(plan, self.call(*args))
        self.assertTrue((self.out / "j0r0/ci.lock.json").is_file())
        self.assertFalse(plan["active"])
        self.call(*args, "--verify", plan["digest"])
        self.call(*args, "--verify", "0"*64, ok=False)
        original = config.read_text()
        config.write_text(original.replace("test", "check"))
        self.call("--policy", config, ok=False)
        config.write_text(original)
        (self.out / "extra").touch()
        self.call(*args, ok=False)
        (self.out / "extra").unlink()
        (self.out / "j0r0/source.json").write_text("changed")
        self.call(*args, ok=False)
        self.flow.write_text(SAMPLE.replace("push", "pull_request"))
        self.call("--policy", config, ok=False)

        self.flow.write_text("on: push\njobs: {caller: {uses: ./.github/workflows/leaf.yml}}")
        self.flow.with_name("leaf.yml").write_text(SAMPLE.replace("push", "workflow_call"))
        source = self.call()["source"]
        config.write_text(json.dumps(dict(source=source, profiles={"j0r0": profile})))
        self.call("--policy", config, ok=False)
        config.write_text(json.dumps(dict(source=source, profiles={"j1r0": profile})))
        self.assertEqual(self.call("--policy", config)["missing"], [])

    def test_graph_and_untrusted_values(self):
        self.flow.write_text(SAMPLE + """    strategy:
      matrix:
        os: [a, b]
        v: [1, 2]
        exclude: [{os: a, v: 2}]
        include: [{os: c, v: 3}]
  next:
    needs: check
    runs-on: macos-latest
    permissions: write-all
    steps:
      - uses: ./.github/actions/example
      - run: touch CANARY
""")
        action = self.repo / ".github/actions/example/action.yaml"
        action.parent.mkdir(parents=True)
        action.write_text("runs: {using: composite, steps: [{run: 'echo CANARY'}]}")
        plan = self.call("--out", self.out)
        self.assertEqual(len(plan["jobs"][0]["rows"]), 4)
        self.assertEqual(plan["jobs"][1]["needs"], [0])
        self.assertEqual(len(plan["files"]), 2)
        self.assertIn("permissions", plan["jobs"][1]["review"])
        self.assertFalse((self.base / "CANARY").exists())
        for f in self.out.rglob("*"):
            if f.is_file():
                self.assertNotIn(b"CANARY", f.read_bytes())
        composite = next(f for f in plan["files"] if "calls" in f)
        self.assertIn("unsupported-command", composite["review"])
        action.write_text("runs: {using: composite, steps: [{uses: 'example/action@v2'}]}")
        self.assertIn("external-action", next(f for f in self.call()["files"] if "calls" in f)["review"])
        action.write_text("runs: {using: node20, main: index.js}")
        self.call(ok=False)
        action.write_text("runs: {using: composite, steps: [{run: 'echo changed'}]}")
        self.assertNotEqual(self.call()["digest"], plan["digest"])

    def test_nested_controls_and_untrusted_commands(self):
        self.flow.write_text("""on: [push, pull_request]
permissions: {contents: read}
jobs:
  checks:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache@v4
        with: {path: CANARY, key: CANARY}
      - if: failure()
        run: echo CANARY
        env: {PASSWORD: CANARY}
""")
        plan = self.call()
        self.assertIn("actions/cache", plan["jobs"][0]["review"])
        self.assertEqual(plan["files"][0]["events"], ["push", "pull_request"])
        self.assertIn("unsupported-command", plan["jobs"][0]["review"])
        self.assertEqual(plan["jobs"][0]["conditions"], [None, "failure()"])

    def test_malformed(self):
        for bad in ["jobs: !!python/object:CANARY {}", "jobs: &x [*x]", "jobs: {}\njobs: {}",
                    "jobs: {a: {needs: a, steps: []}}", "jobs: {a: {uses: ./../../CANARY}}",
                    "jobs: {a: {<<: {steps: []}}}", "jobs: " + "["*100 + "]"*100]:
            self.flow.write_text("on: push\n" + bad)
            self.call(ok=False)
        self.flow.unlink()
        self.flow.symlink_to(SCRIPT)
        self.call(ok=False)


    def test_reusable_and_unmapped(self):
        self.flow.write_text("""on: workflow_dispatch
concurrency: CANARY
jobs:
  reuse:
    uses: ./.github/workflows/reuse.yaml
  other:
    needs: reuse
    runs-on: macos-latest
    timeout-minutes: 90
    strategy:
      matrix: '${{ fromJSON(inputs.data) }}'
    unknown-gate: CANARY
    steps:
      - uses: actions/upload-artifact@v4
""")
        self.flow.with_name("reuse.yaml").write_text(SAMPLE.replace("push", "workflow_call"))
        plan = self.call()
        self.assertEqual(plan["jobs"][0]["calls"], {"0": 1})
        self.assertEqual(plan["waves"], [[2], [0], [1]])
        self.assertEqual(plan["missing"], ["j2r0"])
        self.assertIn("concurrency", plan["files"][0]["review"])
        self.assertEqual(plan["jobs"][1]["rows"], [])
        self.assertTrue({"unsupported-matrix", "unknown", "unsupported-platform",
                         "lease-limit", "actions/upload-artifact"} <= set(plan["jobs"][1]["review"]))
        self.assertEqual(plan["jobs"][2]["commands"], ["cargo-test-frozen"])
        self.flow.with_name("reuse.yaml").write_text(self.flow.read_text())
        self.call(ok=False)

    def test_symlink_and_step_order(self):
        self.flow.write_text(SAMPLE + "      - run: echo CANARY\n")
        first = self.call("--out", self.out)
        target = self.out / "map.json"
        target.rename(self.base / "copy")
        target.symlink_to(self.base / "copy")
        self.call("--out", self.out, "--verify", first["digest"], ok=False)
        self.flow.write_text(SAMPLE.replace("cargo test --frozen", "echo CANARY") +
                             "      - run: cargo test --frozen\n")
        self.assertNotEqual(first["digest"], self.call()["digest"])

if __name__ == "__main__":
    unittest.main()
