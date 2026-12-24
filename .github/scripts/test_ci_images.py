"""Exercise the phase image contract without a registry or a Docker daemon."""
import hashlib
import os
import shutil
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
RECIPE = ROOT / ".github/ci/Dockerfile"
WORKFLOW = ROOT / ".github/workflows/ci-images.yml"


def workflow():
    return yaml.load(WORKFLOW.read_text(), Loader=yaml.BaseLoader)


class ImageTests(unittest.TestCase):
    def test_native_publication_is_main_only(self):
        spec = workflow()
        self.assertEqual(set(spec["on"]), {"push", "workflow_dispatch"})
        self.assertEqual(spec["on"]["push"]["branches"], ["main"])
        self.assertIn(".github/ci/Dockerfile", spec["on"]["push"]["paths"])
        self.assertEqual(spec["permissions"], {})
        job = spec["jobs"]["build"]
        self.assertEqual(job["if"], "github.ref == 'refs/heads/main'")
        self.assertEqual(job["permissions"], {"contents": "read", "packages": "write"})
        self.assertEqual(job["runs-on"]["group"], "epiphytic-ci")
        self.assertEqual(job["runs-on"]["labels"], "${{ matrix.labels }}")
        self.assertEqual(job["strategy"]["matrix"]["include"], [
            {"arch": "amd64", "labels": ["self-hosted", "Linux", "X64", "bel-ci"]},
            {"arch": "arm64", "labels": ["self-hosted", "Linux", "ARM64", "laptop-ci"]},
        ])
        checkout = job["steps"][0]
        self.assertEqual(checkout["with"]["persist-credentials"], "false")
        self.assertRegex(checkout["uses"], r"^actions/checkout@[0-9a-f]{40}$")
        self.assertNotIn(":latest", WORKFLOW.read_text())

    def test_image_includes_the_locked_tools(self):
        source = RECIPE.read_text()
        for line in source.splitlines():
            if line.startswith("FROM "):
                self.assertRegex(line, r"@sha256:[0-9a-f]{64}(?: AS \w+)?$")
        for item in ("ubuntu:24.04", "rust:1.100.1", "node:22-", "rustfmt", "clippy",
                     "wasm32-unknown-unknown", "rdflib==7.4.0", "worker-build --version 0.9.0 --locked",
                     "wrangler@4.170.0", "sqlite3", "openssh-client", "gnome-keyring", "sccache", "sha256sum",
                     "lean-4.36.0-linux.tar.zst", "2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb"):
            self.assertIn(item, source)
        self.assertIn("/opt/py/bin/python3 -m pip install --no-cache-dir rdflib==7.4.0", source)
        self.assertNotIn("GITHUB_TOKEN", source)

    def test_offline_image_check_exercises_worker_signatures(self):
        steps = workflow()["jobs"]["build"]["steps"]
        script = next(step["run"] for step in steps if step.get("id") == "build")
        offline = script.split("docker run --rm --network none", 1)[1]
        for operation in ("-q -t ed25519", "-Y sign", "-Y verify"):
            self.assertIn("ssh-keygen " + operation, offline)

    def test_build_checks_and_push_use_one_image(self):
        job = workflow()["jobs"]["build"]
        steps = {step["id"]: step for step in job["steps"] if "id" in step}
        for arch, fail in (("amd64", False), ("arm64", False), ("arm64", True)):
            with self.subTest(arch=arch, fail=fail), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                # macOS ships shasum instead of the Linux sha256sum frontend.
                if not shutil.which("sha256sum", path="/usr/bin:/bin"):
                    sha = root / "sha256sum"
                    sha.write_text('#!/bin/sh\nexec shasum -a 256 "$@"\n')
                    sha.chmod(0o700)
                fake = root / "docker"
                fake.write_text("""#!/usr/bin/env bash
set -eu
echo "$1" >> "$RUNNER_TEMP/calls"
case "$1" in
    buildx) [[ "$2" == version ]] ;;
    build) cmp - .github/ci/Dockerfile; test -z "${GH_TOKEN:-}" ;;
    run) test -z "${GH_TOKEN:-}"; test "$FAIL" == no ;;
    push)
        test "$2" == "$EXPECTED"
        test -z "$(grep -l "$GH_TOKEN" "$DOCKER_CONFIG/config.json" || true)"
        printf 'ghcr.io\\n' | docker-credential-phase get | python3 -c 'import json,os,sys; assert json.load(sys.stdin)["Secret"] == os.environ["GH_TOKEN"]'
        echo "$2: digest: sha256:$DIGEST size: 777"
        ;;
    image) [[ "$2" == rm ]] ;;
    *) exit 1 ;;
esac
""")
                fake.chmod(0o700)
                tag = hashlib.sha256(RECIPE.read_bytes()).hexdigest()
                image = f"ghcr.io/epiphytic/tixology-ci:{arch}-{tag}"
                env = dict(PATH=f"{root}:/usr/bin:/bin", ARCH=arch,
                           RUNNER_TEMP=tmp, EXPECTED=image, DIGEST="a" * 64,
                           GITHUB_ACTOR="ci", GITHUB_STEP_SUMMARY=str(root / "summary"),
                           GITHUB_OUTPUT=str(root / "out"), FAIL="yes" if fail else "no")

                def run(name):
                    return subprocess.run(["bash", "-eo", "pipefail", "-c", steps[name]["run"]],
                                          cwd=ROOT, env=env, capture_output=True, text=True)

                result = run("build")
                if not fail:
                    self.assertEqual(result.returncode, 0, result)
                    env["IMAGE"] = image
                    env["GH_TOKEN"] = "fixture-not-a-credential"
                    result = run("publish")
                    self.assertEqual(result.returncode, 0, result)
                    self.assertIn("ghcr.io/epiphytic/tixology-ci@sha256:" + env["DIGEST"],
                                  (root / "summary").read_text())
                    self.assertNotIn(env["GH_TOKEN"], result.stdout + result.stderr)
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn("push", (root / "calls").read_text())
                self.assertFalse(list(root.glob("docker.*")))
