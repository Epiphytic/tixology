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

    def test_workflow_selection_and_rejection(self):
        other = self.flow.with_name("other.yml")
        other.write_text("on: push\njobs: {ignored: {runs-on: ubuntu-latest, steps: [{run: 'echo CANARY'}]}}")
        leaf = self.flow.with_name("leaf.yml")
        leaf.write_text(SAMPLE.replace("push", "workflow_call"))
        self.flow.write_text("on: workflow_dispatch\njobs: {caller: {uses: ./.github/workflows/leaf.yml}}")
        plan = self.call("--workflow", ".github/workflows/check.yml", "--out", self.out)
        self.assertEqual(plan["selected"], [".github/workflows/check.yml"])
        self.assertEqual(len(plan["files"]), 2)
        self.assertEqual(plan["missing"], ["j1r0"])
        self.call("--workflow", ".github/workflows/check.yml",
                  "--workflow", ".github/workflows/check.yml", ok=False)
        self.call("--workflow", "docs/not-a-workflow.yml", ok=False)
        self.call("--workflow", ".github/workflows/check.txt", ok=False)
        self.call("--workflow", ".github/workflows/../workflows/check.yml", ok=False)
        linked = self.flow.with_name("linked.yml")
        linked.symlink_to(leaf)
        self.call("--workflow", ".github/workflows/linked.yml", ok=False)

    def test_structural_fields_and_diagnostics(self):
        self.flow.write_text("""on:
  workflow_dispatch:
  push:
    branches: [main]
    paths: [Dockerfile]
concurrency:
  group: CANARY-group
  cancel-in-progress: false
jobs:
  build:
    strategy:
      fail-fast: false
      matrix:
        include:
          - arch: amd64
            labels: [self-hosted, Linux, X64, CANARY]
    runs-on:
      group: CANARY-runner-group
      labels: ${{ matrix.labels }}
    steps:
      - run: echo CANARY
      - if: always() && steps.build.outputs.image != ''
        run: echo CANARY
  mac:
    runs-on: [self-hosted, macOS, ARM64, CANARY]
    concurrency:
      group: CANARY-mac
      cancel-in-progress: true
    steps:
      - run: echo CANARY
""")
        plan = self.call("--workflow", ".github/workflows/check.yml", "--out", self.out)
        build_review = set(plan["jobs"][0]["review"])
        mac_review = set(plan["jobs"][1]["review"])
        file_review = set(plan["files"][0]["review"])
        self.assertIn("serialize-concurrency", file_review)
        self.assertTrue({"self-hosted-runner", "fail-fast-false", "always-cleanup"} <= build_review)
        self.assertEqual(plan["jobs"][0]["conditions"], [None, "opaque"])
        self.assertTrue({"self-hosted-runner", "native-macos", "unsupported-platform",
                         "cancel-in-progress"} <= mac_review)
        for f in self.out.rglob("*"):
            if f.is_file():
                self.assertNotIn(b"CANARY", f.read_bytes())

    def test_host_image_builder_and_admission_profiles(self):
        (self.repo / "Dockerfile").write_text("FROM scratch\n")
        (self.repo / "probe.py").write_text("print('ok')\n")
        self.flow.write_text("""on:
  workflow_dispatch:
  push:
    branches: [main]
    paths: [Dockerfile]
concurrency:
  group: phase-images-${{ github.ref }}
  cancel-in-progress: false
jobs:
  build:
    permissions:
      contents: read
      packages: write
    strategy:
      fail-fast: false
      matrix:
        include:
          - arch: amd64
            labels: [self-hosted, Linux, X64, bel-ci]
    runs-on:
      group: epiphytic-ci
      labels: ${{ matrix.labels }}
    timeout-minutes: 60
    steps:
      - run: echo CANARY
""")
        mac = self.flow.with_name("mac.yml")
        mac.write_text("""on: workflow_dispatch
permissions:
  contents: read
jobs:
  qualify:
    if: github.ref == 'refs/heads/main'
    runs-on:
      group: epiphytic-ci
      labels: [self-hosted, macOS, ARM64, laptop-ci]
    timeout-minutes: 20
    steps:
      - run: python3 -B probe.py
""")
        preview = self.call("--workflow", ".github/workflows/check.yml",
                            "--workflow", ".github/workflows/mac.yml")
        builder = dict(
            kind="image-builder", version=1, platform="linux/amd64",
            runner_group="epiphytic-ci",
            runner_labels=["self-hosted", "Linux", "X64", "bel-ci"],
            recipe="Dockerfile", context="none", offline_verify=True, cleanup_always=True,
            registry=dict(
                mode="shadow",
                target="127.0.0.1:5000/shadow/tixology-ci",
                forbidden_targets=["ghcr.io/epiphytic/tixology-ci", "ghcr.io/", "docker.io/",
                                   "gcr.io/", "registry-1.docker.io/"],
                credential_broker="shadow-registry-broker",
            ),
            tools={"python3": "3.11.0"},
            inputs=["Dockerfile"],
            fixtures=[],
            fetch_refs=[],
            checks=[dict(check_id="build", version="1", argv=["python3", "probe.py"], cwd=".", timeout=900)],
        )
        host = dict(
            kind="host", version=1, platform="darwin/arm64",
            runner_group="epiphytic-ci",
            runner_labels=["self-hosted", "macOS", "ARM64", "laptop-ci"],
            volume="checkout",
            tools={"python3": "3.11.0"},
            inputs=["probe.py"],
            fixtures=[],
            fetch_refs=[],
            checks=[dict(check_id="qualify", version="1", argv=["python3", "-B", "probe.py"], cwd=".", timeout=900)],
        )
        admission = {
            "0": dict(
                events=["push", "workflow_dispatch"],
                push=dict(branches=["main"], paths=["Dockerfile"]),
                workflow_dispatch=True,
                ref_guard="refs/heads/main",
                concurrency=dict(group="phase-images-${{ github.ref }}", cancel_in_progress=False),
                fail_fast=False,
                permissions=dict(contents="read", packages="write"),
                shadow_isolation=True,
            ),
            "1": dict(
                events=["workflow_dispatch"],
                workflow_dispatch=True,
                ref_guard="refs/heads/main",
                concurrency=None,
                fail_fast=True,
                permissions=dict(contents="read"),
                shadow_isolation=False,
            ),
        }
        config = self.base / "policy.json"
        policy = dict(source=preview["source"], profiles={"j0r0": builder, "j1r0": host}, admission=admission)
        config.write_text(json.dumps(policy))
        args = ["--workflow", ".github/workflows/check.yml",
                "--workflow", ".github/workflows/mac.yml",
                "--policy", config, "--out", self.out]
        plan = self.call(*args)
        self.assertEqual(plan["missing"], [])
        self.assertTrue((self.out / "j0r0/builder.lock.json").is_file())
        self.assertTrue((self.out / "j1r0/host.lock.json").is_file())
        self.assertTrue((self.out / "admission.json").is_file())
        self.assertEqual(plan, self.call(*args))
        self.call(*args, "--verify", plan["digest"])

        # Tampering with admission.json or lock files fails verification.
        saved_adm = (self.out / "admission.json").read_bytes()
        (self.out / "admission.json").write_text("{}")
        self.call(*args, "--verify", plan["digest"], ok=False)
        (self.out / "admission.json").write_bytes(saved_adm)

        # Reject unsafe image-builder variants.
        for mutate in (
            lambda b: b["registry"].update(mode="production"),
            lambda b: b["registry"].update(target="ghcr.io/epiphytic/tixology-ci"),
            lambda b: b["registry"].update(target="127.0.0.1:5000/shadow/app:latest"),
            lambda b: b["registry"].update(forbidden_targets=["ghcr.io/"]),
            lambda b: b.update(offline_verify=False),
            lambda b: b.update(cleanup_always=False),
            lambda b: b.update(context="checkout"),
            lambda b: b.update(inputs=["probe.py"]),
            lambda b: b["checks"][0].update(timeout=901),
            lambda b: b["checks"][0].update(argv=["python3", "--token=secret"]),
        ):
            bad_builder = json.loads(json.dumps(builder))
            mutate(bad_builder)
            bad = dict(source=preview["source"], profiles={"j0r0": bad_builder, "j1r0": host}, admission=admission)
            config.write_text(json.dumps(bad))
            self.call("--workflow", ".github/workflows/check.yml",
                      "--workflow", ".github/workflows/mac.yml", "--policy", config, ok=False)

        # Reject shadow_isolation=False when packages: write is declared.
        bad_adm = json.loads(json.dumps(admission))
        bad_adm["0"]["shadow_isolation"] = False
        config.write_text(json.dumps(dict(source=preview["source"], profiles={"j0r0": builder, "j1r0": host}, admission=bad_adm)))
        self.call("--workflow", ".github/workflows/check.yml",
                  "--workflow", ".github/workflows/mac.yml", "--policy", config, ok=False)

        # Reject shell tool or secret input in host profile.
        bad_host = json.loads(json.dumps(host))
        bad_host["tools"] = {"bash": "5.2.0"}
        bad_host["checks"][0]["argv"] = ["bash", "-c", "true"]
        config.write_text(json.dumps(dict(source=preview["source"], profiles={"j0r0": builder, "j1r0": bad_host}, admission=admission)))
        self.call("--workflow", ".github/workflows/check.yml",
                  "--workflow", ".github/workflows/mac.yml", "--policy", config, ok=False)

        (self.repo / ".env").write_text("SECRET=1\n")
        bad_host = json.loads(json.dumps(host))
        bad_host["inputs"] = [".env"]
        config.write_text(json.dumps(dict(source=preview["source"], profiles={"j0r0": builder, "j1r0": bad_host}, admission=admission)))
        self.call("--workflow", ".github/workflows/check.yml",
                  "--workflow", ".github/workflows/mac.yml", "--policy", config, ok=False)

    def test_pull_request_admission_partial_push_nullable_ref_guard_and_dynamic_concurrency(self):
        self.flow.write_text("""on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
    paths: ['src/**']
    types: [opened, synchronize]
concurrency:
  group: ci-${{ github.event_name }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: cargo test --frozen
""")
        (self.repo / "Cargo.lock").write_text("input")
        preview = self.call("--workflow", ".github/workflows/check.yml")
        self.assertIn("dynamic-concurrency", preview["files"][0]["review"])
        self.assertNotIn("serialize-concurrency", preview["files"][0]["review"])
        self.assertNotIn("cancel-in-progress", preview["files"][0]["review"])

        profile = dict(version=1, platform="linux/amd64", tools={"cargo": "1.92.0"},
                       image="example/ci@sha256:" + "a" * 64, inputs=["Cargo.lock"],
                       fixtures=[], fetch_refs=[], checks=[dict(check_id="unit", version="1",
                       argv=["cargo", "test", "--frozen"], timeout=800, cwd=".")])
        admission = {
            "0": dict(
                events=["push", "pull_request"],
                push=dict(branches=["main"]),
                pull_request=dict(branches=["main"], paths=["src/**"],
                                  types=["opened", "synchronize"], same_repo_only=True),
                workflow_dispatch=False,
                ref_guard=None,
                concurrency=dict(
                    group="ci-${{ github.event_name }}-${{ github.ref }}",
                    cancel_in_progress=False,
                ),
                fail_fast=True,
                permissions=dict(contents="read"),
                shadow_isolation=False,
            )
        }
        config = self.base / "policy.json"
        config.write_text(json.dumps(dict(source=preview["source"], profiles={"j0r0": profile}, admission=admission)))
        args = ["--workflow", ".github/workflows/check.yml", "--policy", config, "--out", self.out]
        plan = self.call(*args)
        self.assertEqual(plan["missing"], [])
        saved = json.loads((self.out / "admission.json").read_text())
        self.assertIsNone(saved["0"]["ref_guard"])
        self.assertEqual(saved["0"]["push"], {"branches": ["main"]})
        self.assertEqual(saved["0"]["pull_request"]["same_repo_only"], True)

        # Both reviewed cancel_in_progress policy tokens pass validation and --verify.
        for token in ("pull_request_attempt_1", "pull_request"):
            tok_adm = json.loads(json.dumps(admission))
            tok_adm["0"]["concurrency"]["cancel_in_progress"] = token
            tok_out = self.base / f"candidate-{token}"
            config.write_text(json.dumps(dict(source=preview["source"], profiles={"j0r0": profile}, admission=tok_adm)))
            tok_args = ["--workflow", ".github/workflows/check.yml", "--policy", config, "--out", tok_out]
            tok_plan = self.call(*tok_args)
            self.call(*tok_args, "--verify", tok_plan["digest"])
            tok_saved = json.loads((tok_out / "admission.json").read_text())
            self.assertEqual(tok_saved["0"]["concurrency"]["cancel_in_progress"], token)

        # Reject malformed pull_request filter, empty push filter, mismatched events, and arbitrary cancel_in_progress values.
        for mutate in (
            lambda a: a["0"].update(push={}),
            lambda a: a["0"].update(pull_request={}),
            lambda a: a["0"]["pull_request"].update(same_repo_only="true"),
            lambda a: a["0"]["pull_request"].update(extra=["bad"]),
            lambda a: a["0"]["pull_request"].update(types=["opened", "opened"]),
            lambda a: a["0"].update(events=["push"]),
            lambda a: a["0"].update(ref_guard=""),
            lambda a: a["0"]["concurrency"].update(cancel_in_progress="${{ github.event_name == 'pull_request' }}"),
            lambda a: a["0"]["concurrency"].update(cancel_in_progress="always"),
            lambda a: a["0"]["concurrency"].update(cancel_in_progress=1),
        ):
            bad_adm = json.loads(json.dumps(admission))
            mutate(bad_adm)
            config.write_text(json.dumps(dict(source=preview["source"], profiles={"j0r0": profile}, admission=bad_adm)))
            self.call("--workflow", ".github/workflows/check.yml", "--policy", config, ok=False)


if __name__ == "__main__":
    unittest.main()
