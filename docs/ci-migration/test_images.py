"""Validate MCI-06 conversion, shadow image isolation, admission, and macOS qualification."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))


def _load_workflow(name):
    return yaml.load((ROOT / ".github/workflows" / name).read_text(), Loader=yaml.BaseLoader)


def _write_fake_docker(root, *, buildx_missing=False, fail_verify=False, fail_push=False,
                       fail_rm=False, bad_digest=False, wrong_digest=False, block_on=None,
                       release_file=None, child_pid_file=None):
    if not shutil.which("sha256sum", path="/usr/bin:/bin"):
        sha = root / "sha256sum"
        sha.write_text('#!/bin/sh\nexec shasum -a 256 "$@"\n')
        sha.chmod(0o700)
    fake = root / "docker"
    digest = "not-a-digest" if bad_digest else ("b" * 64 if wrong_digest else "a" * 64)
    block_cmd = ""
    if block_on:
        marker = root / f"{block_on}.started"
        pid_write = f'echo $$ > "{child_pid_file}"' if child_pid_file else ""
        block_cmd = f"""
    if [[ "$1" == "{block_on}" ]]; then
        {pid_write}
        touch "{marker}"
        while [[ ! -e "{release_file}" ]]; do sleep 0.05; done
    fi"""
    fake.write_text(f"""#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "$TEST_LOG"
{block_cmd}
case "$1" in
    buildx)
        if [[ "{str(buildx_missing).lower()}" == "true" && ! -x "${{DOCKER_CONFIG:-}}/cli-plugins/docker-buildx" ]]; then
            exit 1
        fi
        [[ "$2" == "version" ]]
        echo "github.com/docker/buildx v0.39.1"
        ;;
    build)
        cmp - "$RECIPE_PATH"
        test -z "${{GH_TOKEN:-}}"
        echo "$*" | grep -q -- "--provenance=false"
        ;;
    run)
        test -z "${{GH_TOKEN:-}}"
        echo "$*" | grep -q -- "--network none"
        if [[ "{str(fail_verify).lower()}" == "true" ]]; then
            echo "simulated offline verify failure" >&2
            exit 1
        fi
        ;;
    push)
        test "$2" == "$EXPECTED_TARGET"
        test -z "$(grep -l "$SHADOW_TOKEN" "$DOCKER_CONFIG/config.json" || true)"
        printf '%s\\n' "$EXPECTED_HOST" | docker-credential-phase get | python3 -c 'import json,os,sys; d=json.load(sys.stdin); assert d["Secret"] == os.environ["SHADOW_TOKEN"] and d["Username"] == os.environ["SHADOW_ACTOR"]'
        if [[ "{str(fail_push).lower()}" == "true" ]]; then
            echo "simulated push failure" >&2
            exit 1
        fi
        echo "$2: digest: sha256:{digest} size: 777"
        ;;
    image)
        [[ "$2" == "rm" ]]
        echo "$3" >> "$REMOVED_LOG"
        if [[ "{str(fail_rm).lower()}" == "true" ]]; then
            echo "simulated rm failure" >&2
            exit 1
        fi
        ;;
    *)
        exit 1
        ;;
esac
""")
    fake.chmod(0o700)
    return fake


class Mci06ConversionAndParity(unittest.TestCase):
    def test_end_to_end_conversion_matches_original_workflows(self):
        import images

        ci_wf = _load_workflow("ci-images.yml")
        mac_wf = _load_workflow("macos-file-events.yml")

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            result = images.convert_and_verify(ROOT, work)
            plan = result["plan"]
            out = Path(result["out"])
            self.assertFalse(plan["active"])
            self.assertEqual(plan["missing"], [])
            self.assertEqual(plan["selected"], [
                ".github/workflows/ci-images.yml",
                ".github/workflows/macos-file-events.yml",
            ])
            self.assertEqual(set(plan["profiles"]), {"j0r0", "j0r1", "j1r0"})
            self.assertTrue((out / "workflow.ttl").is_file())
            self.assertTrue((out / "admission.json").is_file())
            self.assertTrue((out / "j0r0/builder.lock.json").is_file())
            self.assertTrue((out / "j0r1/builder.lock.json").is_file())
            self.assertTrue((out / "j1r0/host.lock.json").is_file())

            adm = json.loads((out / "admission.json").read_text())
            self.assertEqual(adm["0"]["events"], ["push", "workflow_dispatch"])
            self.assertEqual(adm["0"]["push"]["branches"], ci_wf["on"]["push"]["branches"])
            self.assertEqual(adm["0"]["push"]["paths"], ci_wf["on"]["push"]["paths"])
            self.assertEqual(adm["0"]["ref_guard"], "refs/heads/main")
            self.assertEqual(adm["0"]["concurrency"], {
                "group": ci_wf["concurrency"]["group"],
                "cancel_in_progress": False,
            })
            self.assertFalse(adm["0"]["fail_fast"])
            self.assertTrue(adm["0"]["shadow_isolation"])
            self.assertEqual(adm["0"]["permissions"], ci_wf["jobs"]["build"]["permissions"])

            self.assertEqual(adm["1"]["events"], ["workflow_dispatch"])
            self.assertEqual(adm["1"]["ref_guard"], "refs/heads/main")
            self.assertIsNone(adm["1"]["concurrency"])
            self.assertEqual(adm["1"]["permissions"], mac_wf["permissions"])

            j0r0 = json.loads((out / "j0r0/builder.lock.json").read_text())["plan"]
            j0r1 = json.loads((out / "j0r1/builder.lock.json").read_text())["plan"]
            j1r0 = json.loads((out / "j1r0/host.lock.json").read_text())["plan"]
            orig_inc = ci_wf["jobs"]["build"]["strategy"]["matrix"]["include"]
            self.assertEqual(j0r0["platform"], "linux/amd64")
            self.assertEqual(j0r0["runner_labels"], orig_inc[0]["labels"])
            self.assertEqual(j0r1["platform"], "linux/arm64")
            self.assertEqual(j0r1["runner_labels"], orig_inc[1]["labels"])
            self.assertEqual(j1r0["platform"], "darwin/arm64")
            self.assertEqual(j1r0["runner_labels"], mac_wf["jobs"]["qualify"]["runs-on"]["labels"])
            self.assertEqual(j1r0["tools"], {"python3": "3.11.0", "rustc": "1.100.1", "cargo": "1.100.1"})
            self.assertEqual(
                set(j1r0["inputs"]),
                {"qa/macos_file_events.py", "docs/ci-migration/images.py", ".github/scripts/runner-rust.sh"},
            )
            self.assertEqual(
                j1r0["checks"][0]["argv"],
                ["python3", "-B", "docs/ci-migration/images.py", "qualify-macos"],
            )
            for lock in (j0r0, j0r1, j1r0):
                for check in lock["checks"]:
                    self.assertLessEqual(check["timeout"], 900)

            # Tampering fails verification.
            (out / "admission.json").write_text("{}")
            with self.assertRaises(subprocess.CalledProcessError):
                images.verify_bundle(ROOT, result["policy_path"], out, plan["digest"])

    def test_trigger_filters_and_manual_invocation_parity(self):
        import images

        policy = images.build_policy("0" * 64)
        ci_adm = policy["admission"]["0"]
        mac_adm = policy["admission"]["1"]

        self.assertTrue(images.evaluate_trigger(
            ci_adm, {"event": "push", "ref": "refs/heads/main",
                     "changed_paths": [".github/ci/Dockerfile"]})["admitted"])
        self.assertTrue(images.evaluate_trigger(
            ci_adm, {"event": "push", "ref": "refs/heads/main",
                     "changed_paths": ["README.md", ".github/workflows/ci-images.yml"]})["admitted"])
        self.assertFalse(images.evaluate_trigger(
            ci_adm, {"event": "push", "ref": "refs/heads/main",
                     "changed_paths": ["docs/README.md"]})["admitted"])
        self.assertFalse(images.evaluate_trigger(
            ci_adm, {"event": "push", "ref": "refs/heads/feature",
                     "changed_paths": [".github/ci/Dockerfile"]})["admitted"])
        self.assertFalse(images.evaluate_trigger(
            ci_adm, {"event": "pull_request", "ref": "refs/heads/main",
                     "changed_paths": [".github/ci/Dockerfile"]})["admitted"])
        self.assertTrue(images.evaluate_trigger(
            ci_adm, {"event": "workflow_dispatch", "ref": "refs/heads/main"})["admitted"])
        self.assertFalse(images.evaluate_trigger(
            ci_adm, {"event": "workflow_dispatch", "ref": "refs/heads/feature"})["admitted"])

        self.assertTrue(images.evaluate_trigger(
            mac_adm, {"event": "workflow_dispatch", "ref": "refs/heads/main"})["admitted"])
        self.assertFalse(images.evaluate_trigger(
            mac_adm, {"event": "workflow_dispatch", "ref": "refs/heads/feature"})["admitted"])
        self.assertFalse(images.evaluate_trigger(
            mac_adm, {"event": "push", "ref": "refs/heads/main",
                      "changed_paths": ["qa/macos_file_events.py"]})["admitted"])
        self.assertFalse(images.evaluate_trigger(
            mac_adm, {"event": "pull_request", "ref": "refs/heads/main"})["admitted"])

    def test_concurrency_serialization_replaces_pending_only(self):
        import images

        ctrl = images.ConcurrencyController()
        group = "phase-images-refs/heads/main"
        self.assertEqual(ctrl.submit(group, "r1", cancel_in_progress=False),
                         {"status": "running", "active": "r1", "cancelled": None, "replaced": None})
        self.assertEqual(ctrl.submit(group, "r2", cancel_in_progress=False),
                         {"status": "queued", "active": "r1", "cancelled": None, "replaced": None})
        self.assertEqual(ctrl.submit(group, "r3", cancel_in_progress=False),
                         {"status": "queued", "active": "r1", "cancelled": None, "replaced": "r2"})
        promoted = ctrl.complete(group, "r1")
        self.assertEqual(promoted, {"status": "running", "active": "r3", "queued": None})
        self.assertEqual(ctrl.cancel_active(group, "r3"), {"status": "cancelled", "active": None})
        self.assertEqual(ctrl.submit(group, "r4", cancel_in_progress=False)["active"], "r4")


class Mci06ShadowImagePipeline(unittest.TestCase):
    def test_dockerfile_pin_validation(self):
        import images

        digest = images.validate_dockerfile_pins(ROOT / ".github/ci/Dockerfile")
        self.assertEqual(digest, hashlib.sha256((ROOT / ".github/ci/Dockerfile").read_bytes()).hexdigest())
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "Dockerfile"
            for content in (
                "FROM ubuntu:24.04\n",
                "FROM ubuntu:latest\n",
                "FROM ubuntu:24.04@sha256:" + "a" * 64 + "\nENV GITHUB_TOKEN=x\n",
            ):
                bad.write_text(content)
                with self.assertRaises(ValueError):
                    images.validate_dockerfile_pins(bad)

    def test_refuses_production_targets_before_docker(self):
        import images

        for bad in (
            "ghcr.io/epiphytic/tixology-ci:amd64-" + "a" * 64,
            "ghcr.io/other/image:tag",
            "docker.io/library/ubuntu:24.04",
            "127.0.0.1:5000/shadow/tixology-ci:latest",
            "127.0.0.1:5000/shadow/tixology-ci@sha256:" + "a" * 64,
            "registry.example.com/shadow/tixology-ci:tag",
        ):
            with self.assertRaises(ValueError):
                images.assert_shadow_target(bad)
        images.assert_shadow_target("127.0.0.1:5000/shadow/tixology-ci:amd64-" + "a" * 64)
        images.assert_shadow_target("shadow.invalid/tixology-ci:arm64-" + "a" * 64)

    def test_pipeline_build_verify_shadow_publish_and_cleanup(self):
        import images

        recipe = ROOT / ".github/ci/Dockerfile"
        recipe_sha = hashlib.sha256(recipe.read_bytes()).hexdigest()
        for arch, buildx_missing in (("amd64", False), ("arm64", False), ("amd64", True)):
            with self.subTest(arch=arch, buildx_missing=buildx_missing), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _write_fake_docker(root, buildx_missing=buildx_missing)
                target = f"127.0.0.1:5000/shadow/tixology-ci:{arch}-{recipe_sha}"
                test_log = root / "calls.log"
                removed_log = root / "removed.log"
                fake_curl = root / "curl"
                fake_curl.write_text("#!/usr/bin/env bash\nexit 0\n")
                fake_curl.chmod(0o700)
                env_path = f"{root}:/usr/bin:/bin"
                extra = dict(
                    TEST_LOG=str(test_log), REMOVED_LOG=str(removed_log),
                    RECIPE_PATH=str(recipe), EXPECTED_TARGET=target,
                    EXPECTED_HOST="127.0.0.1:5000",
                    SHADOW_ACTOR="shadow-ci", SHADOW_TOKEN="fixture-shadow-token-only",
                )
                with mock.patch.dict(os.environ, {"PATH": env_path, **extra}):
                    def fake_fetch(_url, dest):
                        Path(dest).write_bytes(b"fake-buildx")

                    with mock.patch.dict(images.BUILDX_SHA256, {arch: hashlib.sha256(b"fake-buildx").hexdigest()}):
                        res = images.run_image_pipeline(
                            arch=arch,
                            recipe=recipe,
                            shadow_repo="127.0.0.1:5000/shadow/tixology-ci",
                            runner_temp=root,
                            actor="shadow-ci",
                            token="fixture-shadow-token-only",
                            expected_digest="sha256:" + "a" * 64,
                            fetch_buildx=fake_fetch if buildx_missing else None,
                        )
                self.assertEqual(res["outcome"], "passed")
                self.assertTrue(res["cleaned"])
                self.assertEqual(res["digest"], "sha256:" + "a" * 64)
                self.assertEqual(res["target"], target)
                self.assertNotIn("fixture-shadow-token-only", json.dumps(res))
                self.assertEqual(removed_log.read_text().strip(), target)
                self.assertFalse(list(root.glob("docker.*")))
                if arch == "amd64":
                    self.assertIn("4.36.0", images.offline_verify_script())

    def test_digest_mismatch_and_buildx_checksum_failure_clean_up(self):
        import images

        recipe = ROOT / ".github/ci/Dockerfile"
        recipe_sha = hashlib.sha256(recipe.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_fake_docker(root, bad_digest=True)
            target = f"127.0.0.1:5000/shadow/tixology-ci:amd64-{recipe_sha}"
            removed_log = root / "removed.log"
            with mock.patch.dict(os.environ, {
                "PATH": f"{root}:/usr/bin:/bin",
                "TEST_LOG": str(root / "calls.log"),
                "REMOVED_LOG": str(removed_log),
                "RECIPE_PATH": str(recipe),
                "EXPECTED_TARGET": target,
                "EXPECTED_HOST": "127.0.0.1:5000",
                "SHADOW_ACTOR": "shadow-ci",
                "SHADOW_TOKEN": "fixture-shadow-token-only",
            }):
                res = images.run_image_pipeline(
                    arch="amd64", recipe=recipe,
                    shadow_repo="127.0.0.1:5000/shadow/tixology-ci",
                    runner_temp=root, actor="shadow-ci",
                    token="fixture-shadow-token-only",
                )
            self.assertEqual(res["outcome"], "failed")
            self.assertEqual(res["reason"], "invalid_digest")
            self.assertEqual(removed_log.read_text().strip(), target)
            self.assertFalse(list(root.glob("docker.*")))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_fake_docker(root, wrong_digest=True)
            target = f"127.0.0.1:5000/shadow/tixology-ci:arm64-{recipe_sha}"
            removed_log = root / "removed.log"
            with mock.patch.dict(os.environ, {
                "PATH": f"{root}:/usr/bin:/bin",
                "TEST_LOG": str(root / "calls.log"),
                "REMOVED_LOG": str(removed_log),
                "RECIPE_PATH": str(recipe),
                "EXPECTED_TARGET": target,
                "EXPECTED_HOST": "127.0.0.1:5000",
                "SHADOW_ACTOR": "shadow-ci",
                "SHADOW_TOKEN": "fixture-shadow-token-only",
            }):
                res = images.run_image_pipeline(
                    arch="arm64", recipe=recipe,
                    shadow_repo="127.0.0.1:5000/shadow/tixology-ci",
                    runner_temp=root, actor="shadow-ci",
                    token="fixture-shadow-token-only",
                    expected_digest="sha256:" + "a" * 64,
                )
            self.assertEqual(res["outcome"], "failed")
            self.assertEqual(res["reason"], "digest_mismatch")
            self.assertTrue(res["cleaned"])
            self.assertEqual(removed_log.read_text().strip(), target)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_fake_docker(root, buildx_missing=True)
            with mock.patch.dict(os.environ, {
                "PATH": f"{root}:/usr/bin:/bin",
                "TEST_LOG": str(root / "calls.log"),
                "REMOVED_LOG": str(root / "removed.log"),
            }):
                res = images.run_image_pipeline(
                    arch="amd64", recipe=recipe,
                    shadow_repo="127.0.0.1:5000/shadow/tixology-ci",
                    runner_temp=root, actor="shadow-ci",
                    token="fixture-shadow-token-only",
                    fetch_buildx=lambda _url, dest: Path(dest).write_bytes(b"corrupted"),
                )
            self.assertEqual(res["outcome"], "failed")
            self.assertEqual(res["reason"], "buildx_checksum_mismatch")
            self.assertTrue(res["cleaned"])
            self.assertFalse(list(root.glob("docker.*")))

    def test_matrix_fail_fast_false_and_selective_rerun(self):
        import images

        recipe = ROOT / ".github/ci/Dockerfile"
        seen = {}

        def fake_runner(arch, **_kwargs):
            seen[arch] = seen.get(arch, 0) + 1
            if arch == "arm64" and seen[arch] == 1:
                return {"arch": arch, "outcome": "failed", "reason": "offline_verify_failed",
                        "digest": None, "cleaned": True}
            return {"arch": arch, "outcome": "passed", "reason": None,
                    "digest": "sha256:" + ("a" if arch == "amd64" else "c") * 64, "cleaned": True}

        with tempfile.TemporaryDirectory() as tmp:
            first = images.run_image_matrix(
                recipe=recipe, shadow_repo="127.0.0.1:5000/shadow/tixology-ci",
                runner_temp=Path(tmp), actor="shadow-ci", token="fixture-shadow-token-only",
                runner=fake_runner,
            )
            self.assertEqual(first["outcome"], "failed")
            self.assertEqual(first["rows"]["amd64"]["outcome"], "passed")
            self.assertEqual(first["rows"]["arm64"]["outcome"], "failed")
            self.assertEqual(seen, {"amd64": 1, "arm64": 1})

            rerun = images.run_image_matrix(
                recipe=recipe, shadow_repo="127.0.0.1:5000/shadow/tixology-ci",
                runner_temp=Path(tmp), actor="shadow-ci", token="fixture-shadow-token-only",
                only_arches=["arm64"], previous=first, runner=fake_runner,
            )
            self.assertEqual(rerun["outcome"], "passed")
            self.assertEqual(rerun["rows"]["amd64"]["digest"], first["rows"]["amd64"]["digest"])
            self.assertEqual(rerun["rows"]["arm64"]["outcome"], "passed")
            self.assertEqual(seen, {"amd64": 1, "arm64": 2})

    def test_cooperative_cancellation_terminates_and_cleans_up(self):
        import images

        recipe = ROOT / ".github/ci/Dockerfile"
        recipe_sha = hashlib.sha256(recipe.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            release = root / "release"
            _write_fake_docker(root, block_on="run", release_file=release)
            target = f"127.0.0.1:5000/shadow/tixology-ci:amd64-{recipe_sha}"
            removed_log = root / "removed.log"
            cancel = threading.Event()

            def trigger():
                deadline = time.monotonic() + 5
                while not (root / "run.started").exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                cancel.set()

            t = threading.Thread(target=trigger, daemon=True)
            t.start()
            with mock.patch.dict(os.environ, {
                "PATH": f"{root}:/usr/bin:/bin",
                "TEST_LOG": str(root / "calls.log"),
                "REMOVED_LOG": str(removed_log),
                "RECIPE_PATH": str(recipe),
                "EXPECTED_TARGET": target,
                "EXPECTED_HOST": "127.0.0.1:5000",
                "SHADOW_ACTOR": "shadow-ci",
                "SHADOW_TOKEN": "fixture-shadow-token-only",
            }):
                res = images.run_image_pipeline(
                    arch="amd64", recipe=recipe,
                    shadow_repo="127.0.0.1:5000/shadow/tixology-ci",
                    runner_temp=root, actor="shadow-ci",
                    token="fixture-shadow-token-only",
                    cancelled=cancel.is_set,
                )
            t.join(timeout=5)
            self.assertEqual(res["outcome"], "cancelled")
            self.assertNotIn("push", (root / "calls.log").read_text())
            self.assertEqual(removed_log.read_text().strip(), target)
            self.assertFalse(list(root.glob("docker.*")))

    def test_original_workflow_script_and_buildx_pin_parity(self):
        import images
        import re
        import textwrap

        ci_wf = _load_workflow("ci-images.yml")
        build_step = next(s["run"] for s in ci_wf["jobs"]["build"]["steps"] if s.get("id") == "build")
        for arch in ("amd64", "arm64"):
            m = re.search(rf"{arch}\)\s+sha=([0-9a-f]{{64}})\s+;;", build_step)
            self.assertIsNotNone(m, arch)
            self.assertEqual(images.BUILDX_SHA256[arch], m.group(1))
        m_script = re.search(r"bash -euo pipefail -c '\n(.*?)\n'", build_step, re.S)
        self.assertIsNotNone(m_script)
        orig_lines = [line for line in textwrap.dedent(m_script.group(1)).splitlines() if line.strip()]
        conv_lines = [line for line in images.offline_verify_script().splitlines() if line.strip()]
        self.assertEqual(conv_lines, orig_lines)

    def test_emitted_checkpointed_cli_phases_execute(self):
        import images

        recipe = ROOT / ".github/ci/Dockerfile"
        recipe_sha = hashlib.sha256(recipe.read_bytes()).hexdigest()
        target = f"127.0.0.1:5000/shadow/tixology-ci:amd64-{recipe_sha}"
        with tempfile.TemporaryDirectory() as bundle_tmp, tempfile.TemporaryDirectory() as run_tmp:
            bundle = images.convert_and_verify(ROOT, Path(bundle_tmp))
            checks = json.loads((Path(bundle["out"]) / "j0r0/builder.lock.json").read_text())["plan"]["checks"]
            self.assertEqual([c["check_id"] for c in checks], [
                "build-amd64", "verify-offline-amd64", "publish-shadow-amd64", "cleanup-amd64",
            ])
            root = Path(run_tmp)
            _write_fake_docker(root)
            removed_log = root / "removed.log"
            calls_log = root / "calls.log"
            base_env = {
                "PATH": f"{root}:/usr/bin:/bin",
                "RUNNER_TEMP": str(root),
                "TEST_LOG": str(calls_log),
                "REMOVED_LOG": str(removed_log),
                "RECIPE_PATH": str(recipe),
                "EXPECTED_TARGET": target,
                "EXPECTED_HOST": "127.0.0.1:5000",
                "SHADOW_ACTOR": "shadow-ci",
            }
            for check in checks:
                env = dict(base_env)
                if check["check_id"] == "publish-shadow-amd64":
                    env["SHADOW_TOKEN"] = "fixture-shadow-token-only"
                proc = subprocess.run(
                    [sys.executable, "-B", *check["argv"][1:]],
                    cwd=ROOT, env=env, capture_output=True, text=True,
                )
                self.assertEqual(proc.returncode, 0, f"{check['check_id']}: {proc.stderr} {proc.stdout}")
                payload = json.loads(proc.stdout)
                self.assertEqual(payload["outcome"], "passed")
                self.assertNotIn("fixture-shadow-token-only", proc.stdout + proc.stderr)
                if check["check_id"] == "build-amd64":
                    self.assertFalse(removed_log.exists())
                if check["check_id"] == "publish-shadow-amd64":
                    self.assertEqual(payload["digest"], "sha256:" + "a" * 64)
            self.assertEqual(removed_log.read_text().strip(), target)
            self.assertFalse(list(root.glob("docker.*")))

    def test_run_cancellable_handles_large_stderr_output(self):
        import images

        payload_len = 256 * 1024
        rc, out, err = images._run_cancellable(
            [
                sys.executable, "-c",
                f"import sys; sys.stdout.write('ok\\n'); sys.stderr.write('e' * {payload_len})",
            ],
            env=os.environ.copy(),
            timeout=10,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(out, "ok\n")
        self.assertEqual(len(err), payload_len)

    def test_run_cancellable_sends_sigterm_before_sigkill_for_grandchild(self):
        import images

        for mode in ("cancel", "timeout"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                pid_file = root / "grandchild.pid"
                ready_file = root / "ready"
                script = root / "parent.py"
                script.write_text(f"""import os, signal, subprocess, sys, time
from pathlib import Path
child = subprocess.Popen(
    [sys.executable, "-c", "import time; time.sleep(60)"],
    start_new_session=True,
)
Path({str(pid_file)!r}).write_text(str(child.pid))
def handle(signum, _frame):
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    child.wait(timeout=5)
    raise SystemExit(128 + signum)
signal.signal(signal.SIGTERM, handle)
Path({str(ready_file)!r}).write_text("ready")
while True:
    time.sleep(0.05)
""")
                cancel = threading.Event()
                if mode == "cancel":
                    def trigger():
                        deadline = time.monotonic() + 5
                        while not ready_file.exists() and time.monotonic() < deadline:
                            time.sleep(0.02)
                        cancel.set()

                    t = threading.Thread(target=trigger, daemon=True)
                    t.start()
                    rc, _, err = images._run_cancellable(
                        [sys.executable, "-B", str(script)],
                        env=os.environ.copy(),
                        cancelled=cancel.is_set,
                        timeout=10,
                        grace_s=3.0,
                    )
                    t.join(timeout=5)
                    self.assertIsNone(rc)
                    self.assertEqual(err, "cancelled")
                else:
                    rc, _, err = images._run_cancellable(
                        [sys.executable, "-B", str(script)],
                        env=os.environ.copy(),
                        timeout=0.5,
                        grace_s=3.0,
                    )
                    self.assertEqual(rc, 124)
                    self.assertEqual(err, "timeout")

                self.assertTrue(pid_file.exists())
                grandchild_pid = int(pid_file.read_text().strip())
                dead = False
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    try:
                        os.kill(grandchild_pid, 0)
                    except ProcessLookupError:
                        dead = True
                        break
                    time.sleep(0.05)
                if not dead:
                    try:
                        os.killpg(grandchild_pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                self.assertTrue(dead, f"grandchild {grandchild_pid} survived {mode}")

    def test_cli_sigterm_cancels_child_and_cleans_up(self):
        recipe = ROOT / ".github/ci/Dockerfile"
        recipe_sha = hashlib.sha256(recipe.read_bytes()).hexdigest()
        target = f"127.0.0.1:5000/shadow/tixology-ci:amd64-{recipe_sha}"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            release = root / "release"
            pid_file = root / "child.pid"
            removed_log = root / "removed.log"
            calls_log = root / "calls.log"
            _write_fake_docker(root, block_on="run", release_file=release, child_pid_file=pid_file)
            env = {
                "PATH": f"{root}:/usr/bin:/bin",
                "RUNNER_TEMP": str(root),
                "TEST_LOG": str(calls_log),
                "REMOVED_LOG": str(removed_log),
                "RECIPE_PATH": str(recipe),
                "EXPECTED_TARGET": target,
                "EXPECTED_HOST": "127.0.0.1:5000",
                "SHADOW_ACTOR": "shadow-ci",
                "SHADOW_TOKEN": "fixture-shadow-token-only",
            }
            proc = subprocess.Popen(
                [sys.executable, "-B", str(HERE / "images.py"), "image-pipeline",
                 "--arch", "amd64", "--phase", "all"],
                cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                deadline = time.monotonic() + 5
                while not (root / "run.started").exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertTrue((root / "run.started").exists(), "fake docker run did not start")
                proc.send_signal(signal.SIGTERM)
                out, err = proc.communicate(timeout=10)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
            self.assertNotEqual(proc.returncode, 0)
            payload = json.loads(out)
            self.assertEqual(payload["outcome"], "cancelled")
            self.assertTrue(payload["cleaned"], f"stderr={err}")
            self.assertEqual(removed_log.read_text().strip(), target)
            self.assertNotIn("push", calls_log.read_text())
            self.assertFalse(list(root.glob("docker.*")))
            child_pid = int(pid_file.read_text().strip())
            with self.assertRaises(ProcessLookupError):
                os.kill(child_pid, 0)

    def test_matrix_catches_per_arch_oserror_and_redacts_token(self):
        import images

        recipe = ROOT / ".github/ci/Dockerfile"
        secret = "fixture-secret-token-xyz"
        seen = []

        def flaky_runner(arch, **_kwargs):
            seen.append(arch)
            if arch == "amd64":
                raise OSError(f"download failed for {secret}")
            return {"arch": arch, "outcome": "passed", "reason": None,
                    "digest": "sha256:" + "d" * 64, "cleaned": True}

        with tempfile.TemporaryDirectory() as tmp:
            res = images.run_image_matrix(
                recipe=recipe, runner_temp=Path(tmp), actor="shadow-ci",
                token=secret, runner=flaky_runner,
            )
        self.assertEqual(seen, ["amd64", "arm64"])
        self.assertEqual(res["outcome"], "failed")
        self.assertEqual(res["rows"]["amd64"]["outcome"], "failed")
        self.assertIn("OSError", res["rows"]["amd64"]["reason"])
        self.assertNotIn(secret, json.dumps(res))
        self.assertEqual(res["rows"]["arm64"]["outcome"], "passed")

    def test_matrix_refuses_stale_recipe_sha_on_selective_rerun(self):
        import images

        with tempfile.TemporaryDirectory() as tmp:
            recipe_a = Path(tmp) / "Dockerfile.a"
            recipe_b = Path(tmp) / "Dockerfile.b"
            digest = "a" * 64
            recipe_a.write_text(f"FROM ubuntu:24.04@sha256:{digest}\n# version A\n")
            recipe_b.write_text(f"FROM ubuntu:24.04@sha256:{digest}\n# version B\n")

            def ok_runner(arch, **_kwargs):
                return {"arch": arch, "outcome": "passed", "reason": None,
                        "digest": "sha256:" + "c" * 64, "cleaned": True}

            first = images.run_image_matrix(
                recipe=recipe_a, runner_temp=Path(tmp), actor="shadow-ci",
                token="tok", runner=ok_runner,
            )
            self.assertEqual(first["recipe_sha256"], hashlib.sha256(recipe_a.read_bytes()).hexdigest())
            with self.assertRaises(ValueError):
                images.run_image_matrix(
                    recipe=recipe_b, runner_temp=Path(tmp), actor="shadow-ci",
                    token="tok", only_arches=["arm64"], previous=first, runner=ok_runner,
                )
            missing_sha = {"rows": {"amd64": {"arch": "amd64", "outcome": "passed"}}}
            with self.assertRaises(ValueError):
                images.run_image_matrix(
                    recipe=recipe_a, runner_temp=Path(tmp), actor="shadow-ci",
                    token="tok", only_arches=["arm64"], previous=missing_sha, runner=ok_runner,
                )

    def test_download_buildx_retries_and_timeout(self):
        import io
        import images

        calls = []

        class FakeResp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                self.close()

        def fake_opener(url, timeout=None):
            calls.append((url, timeout))
            if len(calls) < 3:
                raise OSError("transient network error")
            return FakeResp(b"buildx-binary-bytes")

        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "docker-buildx"
            with mock.patch("time.sleep", return_value=None):
                ok = images._download_buildx(
                    "https://example.invalid/buildx", dest,
                    timeout=60, retries=5, opener=fake_opener,
                )
            self.assertTrue(ok)
            self.assertEqual(dest.read_bytes(), b"buildx-binary-bytes")
            self.assertEqual(len(calls), 3)
            self.assertTrue(all(t == 60 for _, t in calls))

    def test_pipeline_all_propagates_cleanup_failure(self):
        import images

        recipe = ROOT / ".github/ci/Dockerfile"
        recipe_sha = hashlib.sha256(recipe.read_bytes()).hexdigest()
        target = f"127.0.0.1:5000/shadow/tixology-ci:amd64-{recipe_sha}"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_fake_docker(root, fail_rm=True)
            with mock.patch.dict(os.environ, {
                "PATH": f"{root}:/usr/bin:/bin",
                "TEST_LOG": str(root / "calls.log"),
                "REMOVED_LOG": str(root / "removed.log"),
                "RECIPE_PATH": str(recipe),
                "EXPECTED_TARGET": target,
                "EXPECTED_HOST": "127.0.0.1:5000",
                "SHADOW_ACTOR": "shadow-ci",
                "SHADOW_TOKEN": "fixture-shadow-token-only",
            }):
                res = images.run_image_pipeline(
                    arch="amd64", recipe=recipe,
                    shadow_repo="127.0.0.1:5000/shadow/tixology-ci",
                    runner_temp=root, actor="shadow-ci",
                    token="fixture-shadow-token-only",
                    phase="all",
                )
            self.assertEqual(res["outcome"], "failed")
            self.assertEqual(res["reason"], "cleanup_failed")
            self.assertFalse(res["cleaned"])
            self.assertFalse(list(root.glob("docker.*")))


class Mci06MacosQualification(unittest.TestCase):
    def test_refuses_non_darwin_or_non_arm64(self):
        import images

        with mock.patch("platform.system", return_value="Linux"), \
             mock.patch("platform.machine", return_value="arm64"):
            with self.assertRaises(RuntimeError):
                images.qualify_macos(ROOT)
        with mock.patch("platform.system", return_value="Darwin"), \
             mock.patch("platform.machine", return_value="x86_64"):
            with self.assertRaises(RuntimeError):
                images.qualify_macos(ROOT)

    def test_refuses_mismatched_head(self):
        import images

        with mock.patch("platform.system", return_value="Darwin"), \
             mock.patch("platform.machine", return_value="arm64"):
            with self.assertRaises(ValueError):
                images.qualify_macos(ROOT, expected_head="0" * 40)

    def test_pass_fail_cancel_and_rerun(self):
        import images

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / "probe.py"
            state = root / "count"
            state.write_text("0")
            script.write_text(f"""import sys, time
from pathlib import Path
mode = Path({str(root / "mode")!r}).read_text().strip()
if mode == "pass":
    print("5/5 native watcher trials passed.")
    sys.exit(0)
if mode == "fail":
    print("4/5 native watcher trials passed.")
    sys.exit(1)
if mode == "block":
    time.sleep(30)
""")
            with mock.patch("platform.system", return_value="Darwin"), \
                 mock.patch("platform.machine", return_value="arm64"):
                (root / "mode").write_text("pass")
                ok = images.qualify_macos(ROOT, probe=script)
                self.assertEqual(ok["outcome"], "passed")
                self.assertEqual(ok["trials_passed"], 5)
                self.assertEqual(ok["trials_total"], 5)

                (root / "mode").write_text("fail")
                bad = images.qualify_macos(ROOT, probe=script)
                self.assertEqual(bad["outcome"], "failed")
                self.assertEqual(bad["trials_passed"], 4)

                # Rerun passes.
                (root / "mode").write_text("pass")
                rerun = images.qualify_macos(ROOT, probe=script)
                self.assertEqual(rerun["outcome"], "passed")

                # Cancel terminates process group promptly.
                (root / "mode").write_text("block")
                cancel = threading.Event()
                timer = threading.Timer(0.2, cancel.set)
                timer.start()
                cancelled = images.qualify_macos(ROOT, probe=script, cancelled=cancel.is_set)
                timer.cancel()
                self.assertEqual(cancelled["outcome"], "cancelled")

    def test_emitted_macos_check_supports_expected_head_and_provisions_rust(self):
        import images

        sha = "1" * 40
        policy = images.build_policy("0" * 64, expected_head=sha)
        mac_argv = policy["profiles"]["j1r0"]["checks"][0]["argv"]
        self.assertEqual(
            mac_argv,
            ["python3", "-B", "docs/ci-migration/images.py", "qualify-macos", "--expected-head", sha],
        )
        with self.assertRaises(ValueError):
            images.build_policy("0" * 64, expected_head="not-a-sha")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "fake-rust-bin"
            fake_bin.mkdir()
            rustc = fake_bin / "rustc"
            rustc.write_text('#!/bin/sh\necho "rustc 1.100.1 (fixture)"\n')
            rustc.chmod(0o700)
            rust_setup = root / "runner-rust.sh"
            rust_setup.write_text(f"""#!/usr/bin/env bash
export PATH="{fake_bin}:$PATH"
export MCI06_RUST_PROVISIONED="$RUNNER_TEMP"
""")
            probe = root / "probe.py"
            probe.write_text("""import os, sys
assert os.environ.get("MCI06_RUST_PROVISIONED"), "rust setup script was not sourced"
print("5/5 native watcher trials passed.")
sys.exit(0)
""")
            with mock.patch("platform.system", return_value="Darwin"), \
                 mock.patch("platform.machine", return_value="arm64"):
                res = images.qualify_macos(
                    ROOT, probe=probe, provision_rust=True, rust_script=rust_setup,
                )
            self.assertEqual(res["outcome"], "passed")
            self.assertEqual(res["rust_toolchain"], "1.100.1")
            self.assertEqual(res["trials_passed"], 5)


if __name__ == "__main__":
    unittest.main()
