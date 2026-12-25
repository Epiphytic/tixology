#!/usr/bin/env python3
"""Differential and native contract checks for PCR-01 / PCR-05 (`tix ci ...`).

Compares Rust `tix ci` subcommands side by side against the 3 retained
container/QA Python scripts (`tix_release_prepare.py`, `tix_release_publish.py`,
`tix_shadow_gate.py`). Non-container drivers retired in
`pcr-05-ci-migration-drivers` are verified directly against `tix ci`.

Binary resolution fails closed: pass `--tix-bin`, set `TIXOLOGY_TEST_TIX_BIN`,
or set `CARGO_TARGET_DIR`. There is NO fallback to `PATH`.
"""

import argparse
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / ".github" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import tix_release_prepare as py_prepare  # noqa: E402
import tix_release_publish as py_publish  # noqa: E402
import tix_shadow_gate as py_shadow_gate  # noqa: E402

TIX_BIN = None


def resolve_tix_bin(explicit=None):
    """Resolve the test `tix` binary strictly without falling back to PATH."""
    candidates = []
    if explicit:
        candidates.append(Path(explicit))
    env_bin = os.environ.get("TIXOLOGY_TEST_TIX_BIN")
    if env_bin:
        candidates.append(Path(env_bin))
    target_dir = os.environ.get("CARGO_TARGET_DIR")
    if target_dir:
        candidates.append(Path(target_dir) / "debug" / "tix")
    if not candidates:
        raise RuntimeError(
            "Refusing to fall back to PATH: pass --tix-bin or set TIXOLOGY_TEST_TIX_BIN or CARGO_TARGET_DIR"
        )
    for cand in candidates:
        resolved = cand.resolve()
        if resolved.is_file() and os.access(resolved, os.X_OK):
            print(f"[pcr01-differential] using tix binary: {resolved}", file=sys.stderr, flush=True)
            return resolved
    raise RuntimeError(f"Could not find executable tix binary in: {[str(c) for c in candidates]}")


def run_cli(args, *, cwd=None, env=None, expect_ok=True):
    merged_env = dict(os.environ)
    merged_env.setdefault("GIT_CONFIG_NOSYSTEM", "1")
    merged_env.setdefault("GIT_CONFIG_GLOBAL", "/dev/null")
    merged_env.setdefault("TIX_PYTHON", sys.executable)
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        [str(TIX_BIN), *args],
        cwd=cwd or ROOT,
        env=merged_env,
        text=True,
        capture_output=True,
        check=False,
    )
    if expect_ok and proc.returncode != 0:
        raise AssertionError(
            f"command failed ({proc.returncode}): {args}\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
    if not expect_ok and proc.returncode == 0:
        raise AssertionError(f"expected failure but succeeded: {args}\nstdout={proc.stdout}")
    return proc


def run_json(args, **kwargs):
    return json.loads(run_cli(args, **kwargs).stdout)


def canonical_digest(obj):
    return sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Pcr01DifferentialTests(unittest.TestCase):
    def setUp(self):
        assert TIX_BIN is not None, "TIX_BIN must be set"

    def test_01_shadow_gate_differential_and_identity_guards(self):
        with tempfile.TemporaryDirectory(prefix="pcr01-sg-") as td:
            td_p = Path(td)
            for name, checks, min_rate, exp_passed, exp_total, exp_pass, exp_rate in [
                ("empty", [], 1.0, False, 0, 0, 0.0),
                ("opt_only", [{"check_id": "opt", "required": 0, "state": "failed"}], 1.0, False, 0, 0, 0.0),
                (
                    "mixed",
                    [
                        {"check_id": "c1", "required": 1, "state": "passed"},
                        {"check_id": "c2", "required": 1, "state": "failed"},
                        {"check_id": "c3", "required": 0, "state": "failed"},
                    ],
                    1.0,
                    False,
                    2,
                    1,
                    0.5,
                ),
                (
                    "all_pass",
                    [
                        {"check_id": "c1", "required": 1, "state": "passed"},
                        {"check_id": "c2", "required": 1, "state": "passed"},
                    ],
                    1.0,
                    True,
                    2,
                    2,
                    1.0,
                ),
            ]:
                f = td_p / f"{name}.json"
                f.write_text(json.dumps(checks))
                rs_res = run_json(
                    ["ci", "shadow", "evaluate-gate", "--input", str(f), "--min-pass-rate", str(min_rate)]
                )
                self.assertEqual(rs_res["passed"], exp_passed, name)
                self.assertEqual(rs_res["total_required"], exp_total, name)
                self.assertEqual(rs_res["passed_required"], exp_pass, name)
                self.assertAlmostEqual(rs_res["pass_rate"], exp_rate, msg=name)

            good_ids = {
                "required_checks": [
                    {
                        "check_id": "smoke",
                        "github_check_name": "Phase checks / smoke",
                        "shadow_check_name": "Tix shadow / smoke",
                    }
                ],
                "existing_check_names": ["Phase checks / smoke"],
                "protected_contexts": ["Phase checks / smoke"],
            }
            good_f = td_p / "good_ids.json"
            good_f.write_text(json.dumps(good_ids))
            py_shadow_gate.validate_identities(
                good_ids["required_checks"],
                good_ids["existing_check_names"],
                good_ids["protected_contexts"],
            )
            self.assertTrue(run_json(["ci", "shadow", "validate-identities", "--input", str(good_f)])["ok"])

            # Fail-closed regression: absent, null, and string lists must be rejected.
            for label, payload in [
                ("collision", dict(good_ids, required_checks=[{
                    "check_id": "smoke",
                    "github_check_name": "Phase checks / smoke",
                    "shadow_check_name": "Phase checks / smoke",
                }])),
                ("missing_existing", {k: v for k, v in good_ids.items() if k != "existing_check_names"}),
                ("missing_protected", {k: v for k, v in good_ids.items() if k != "protected_contexts"}),
                ("null_existing", dict(good_ids, existing_check_names=None)),
                ("string_existing", dict(good_ids, existing_check_names="Phase checks / smoke")),
                ("non_str_elem", dict(good_ids, protected_contexts=[123])),
            ]:
                if label == "collision":
                    with self.assertRaises(Exception):
                        py_shadow_gate.validate_identities(
                            payload["required_checks"],
                            payload["existing_check_names"],
                            payload["protected_contexts"],
                        )
                bad_f = td_p / f"bad_{label}.json"
                bad_f.write_text(json.dumps(payload))
                run_cli(["ci", "shadow", "validate-identities", "--input", str(bad_f)], expect_ok=False)

    def test_02_release_prepare_differential(self):
        py_prep = py_prepare._self_check("prepare")
        rs_prep = run_json(["ci", "release", "prepare-self-check", "--mode", "prepare"])
        self.assertEqual(rs_prep["tag"], py_prep["tag"])
        self.assertEqual(rs_prep["notes_sha256"], py_prep["notes_sha256"])

        py_prev = py_prepare._self_check("preview", phase_release_label="true")
        rs_prev = run_json(["ci", "release", "prepare-self-check", "--mode", "preview", "--phase-release-label"])
        self.assertEqual(rs_prev["tag"], py_prev["tag"])
        self.assertEqual(rs_prev["number"], py_prev["number"])

        with tempfile.TemporaryDirectory(prefix="pcr01-prep-") as td:
            td_p = Path(td).resolve()
            env = {
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            repo = td_p / "repo"
            repo.mkdir()
            subprocess.check_call(["git", "init", "-b", "main", str(repo)], env=env, stdout=subprocess.DEVNULL)
            (repo / "README.md").write_text("hello\n")
            subprocess.check_call(["git", "-C", str(repo), "add", "README.md"], env=env)
            subprocess.check_call(["git", "-C", str(repo), "commit", "-m", "init"], env=env, stdout=subprocess.DEVNULL)
            base = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True, env=env).strip()
            notes_text = "# v1.0.0\n\nRelease notes.\n"
            notes = td_p / "v1.0.0.md"
            notes.write_text(notes_text)
            py_blob_sha, py_tree_sha = py_prepare.compute_tree_sha(repo, base, "releases/v1.0.0.md", notes_text.encode())
            rs_tree = run_json([
                "ci", "release", "compute-tree-sha",
                "--repo-dir", str(repo),
                "--base", base,
                "--notes-path", "releases/v1.0.0.md",
                "--notes-file", str(notes),
            ])
            self.assertEqual(rs_tree["tree_sha"], py_tree_sha)
            self.assertEqual(rs_tree["blob_sha"], py_blob_sha)

    def test_03_release_publish_differential(self):
        py_sel = py_publish._self_check("select")
        rs_sel = run_json(["ci", "release", "publish-self-check", "--mode", "select"])
        self.assertEqual(rs_sel["previous_tag"], py_sel["previous_tag"])

        rs_pub = run_json(["ci", "release", "publish-self-check", "--mode", "publish"])
        self.assertTrue(rs_pub["ok"])
        self.assertTrue(rs_pub["ssh_tag_roundtrip"])

        for repo, repo_id, mode, expected_ok in [
            ("epiphytic/tixology-shadow", 999, "shadow", True),
            ("Epiphytic/tixology", 1, "shadow", False),
            ("Epiphytic/tixology", 1, "production", False),
            ("Epiphytic/tixology", 1481722192, "production", True),
        ]:
            if expected_ok:
                py_publish.assert_publication_target(repo, repo_id, mode=mode)
                self.assertTrue(run_json([
                    "ci", "release", "assert-target",
                    "--repository", repo, "--repository-id", str(repo_id), "--mode", mode,
                ])["ok"])
            else:
                with self.assertRaises(Exception):
                    py_publish.assert_publication_target(repo, repo_id, mode=mode)
                run_cli([
                    "ci", "release", "assert-target",
                    "--repository", repo, "--repository-id", str(repo_id), "--mode", mode,
                ], expect_ok=False)

        with tempfile.TemporaryDirectory(prefix="pcr01-pub-") as td:
            td_p = Path(td).resolve()
            os.chmod(td_p, 0o700)
            key = td_p / "tag_ed25519"
            subprocess.check_call(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                stdout=subprocess.DEVNULL,
            )
            os.chmod(key, 0o600)
            pub_line = (td_p / "tag_ed25519.pub").read_text().strip()
            allowed = td_p / "allowed_signers"
            allowed.write_text(f"release@tixology.invalid {pub_line}\n")
            os.chmod(allowed, 0o600)
            commit = "a" * 40
            py_payload = py_publish.build_tag_payload(
                "v1.2.3", commit, "Tix Release Bot", "release@tixology.invalid", 1700000000, "Release v1.2.3\n"
            )
            rs_signed = run_json([
                "ci", "release", "sign-tag",
                "--tag", "v1.2.3",
                "--commit", commit,
                "--tagger-name", "Tix Release Bot",
                "--tagger-email", "release@tixology.invalid",
                "--timestamp", "1700000000",
                "--message", "Release v1.2.3\n",
                "--key", str(key),
            ])
            self.assertEqual(rs_signed["payload"].encode(), py_payload)
            sig_path = td_p / "tag.sig"
            sig_path.write_text(rs_signed["signature"])
            payload_path = td_p / "tag.payload"
            payload_path.write_text(rs_signed["payload"])
            self.assertTrue(run_json([
                "ci", "release", "verify-tag",
                "--payload", str(payload_path),
                "--signature", str(sig_path),
                "--allowed-signers", str(allowed),
                "--tag", "v1.2.3",
                "--commit", commit,
                "--principal", "release@tixology.invalid",
            ])["ok"])

        # Confirm removed CLI test hook --interrupt-after is rejected by production CLI.
        run_cli(["ci", "release", "publish", "--help"], expect_ok=True)
        help_out = run_cli(["ci", "release", "publish", "--help"]).stdout
        self.assertNotIn("--interrupt-after", help_out)

    def test_04_images_differential_and_ref_guard(self):
        for target in [
            "127.0.0.1:5000/shadow/tixology-ci:amd64-abc",
            "shadow.invalid/tixology-ci:arm64-abc",
        ]:
            self.assertTrue(run_json(["ci", "images", "assert-shadow-target", target])["ok"])
        for bad_target in [
            "ghcr.io/epiphytic/tixology-ci:amd64-abc",
            "ghcr.io/epiphytic/tixology-ci-shadow:amd64-abc",
            "127.0.0.1:5000/shadow/tixology-ci:latest",
        ]:
            run_cli(["ci", "images", "assert-shadow-target", bad_target], expect_ok=False)

        with tempfile.TemporaryDirectory(prefix="pcr01-img-") as td:
            td_p = Path(td).resolve()
            adm = {
                "events": ["push", "workflow_dispatch"],
                "push": {"branches": ["main"], "paths": [".github/ci/Dockerfile"]},
                "workflow_dispatch": True,
                "ref_guard": "refs/heads/main",
            }
            adm_f = td_p / "adm.json"
            adm_f.write_text(json.dumps(adm))
            for ev, expected in [
                ({"event": "push", "ref": "refs/heads/main", "changed_paths": [".github/ci/Dockerfile"]}, True),
                ({"event": "push", "ref": "refs/heads/main", "changed_paths": ["README.md"]}, False),
                ({"event": "push", "ref": "refs/heads/dev", "changed_paths": [".github/ci/Dockerfile"]}, False),
                ({"event": "workflow_dispatch", "ref": "refs/heads/main", "changed_paths": []}, True),
            ]:
                ev_f = td_p / "ev.json"
                ev_f.write_text(json.dumps(ev))
                rs_ev = run_json(["ci", "images", "evaluate-trigger", "--admission", str(adm_f), "--event", str(ev_f)])
                self.assertEqual(rs_ev["admitted"], expected, ev)

            # Fail-closed regression: missing ref_guard must NOT admit refs/heads/evil.
            adm_no_guard = {"events": ["workflow_dispatch"], "workflow_dispatch": True}
            evil_ev = {"event": "workflow_dispatch", "ref": "refs/heads/evil", "changed_paths": []}
            adm_ng_f = td_p / "adm_ng.json"
            adm_ng_f.write_text(json.dumps(adm_no_guard))
            evil_f = td_p / "evil.json"
            evil_f.write_text(json.dumps(evil_ev))
            rs_ng = run_json(["ci", "images", "evaluate-trigger", "--admission", str(adm_ng_f), "--event", str(evil_f)])
            self.assertFalse(rs_ng["admitted"])

            good_df = td_p / "Dockerfile"
            good_df.write_text(f"FROM ubuntu:22.04@sha256:{'a' * 64}\n")
            rs_pins = run_json(["ci", "images", "validate-pins", str(good_df)])
            self.assertTrue(rs_pins["ok"])
            self.assertEqual(
                run_json(["ci", "images", "recipe-sha256", str(good_df)])["recipe_sha256"],
                sha256(good_df.read_bytes()).hexdigest(),
            )
            bad_df = td_p / "Dockerfile.bad"
            bad_df.write_text("FROM ubuntu:22.04\n")
            run_cli(["ci", "images", "validate-pins", str(bad_df)], expect_ok=False)

            rs_conv = run_json(["ci", "images", "convert", "--work-dir", str(td_p / "rs-work")])
            self.assertEqual(rs_conv["missing"], [])
            self.assertEqual(sorted(rs_conv["profiles"]), ["j0r0", "j0r1", "j1r0"])

    def test_05_migration_inventory_baseline_report_evidence_differential(self):
        rs_i = run_json(["ci", "migration", "inventory"])
        self.assertEqual(rs_i["revision"], "6e62997b184c2eb0d6d3aae79fa469e73e2b0d8a")
        self.assertEqual(len(rs_i["jobs"]), 16)

        rs_rep = run_json(["ci", "migration", "report"])
        self.assertEqual(rs_rep["jobs"], 1092)
        self.assertEqual(rs_rep["unique_jobs"], 1092)

        rs_ev_rep = run_json(["ci", "migration", "evidence-report"])
        self.assertTrue(rs_ev_rep["ok"])
        self.assertEqual(rs_ev_rep["billing_rows"], 26)
        self.assertEqual(rs_ev_rep["live_attempts"], 4)
        self.assertEqual(rs_ev_rep["live_jobs"], 91)
        self.assertEqual(rs_ev_rep["carried_excluded"], 16)
        self.assertEqual(rs_ev_rep["case_study_telemetry"], 20)
        self.assertEqual(
            rs_ev_rep["verified_digests"]["pins.json"],
            "9cf5c54f185886c8ec99117c1035b460c28f3b974e0d16aee56fd21a0dca69da",
        )

        with tempfile.TemporaryDirectory(prefix="pcr01-mig-") as td:
            td_p = Path(td)
            job = {
                "id": 42, "run_id": 100, "run_attempt": 1, "conclusion": "success",
                "labels": ["self-hosted", "Linux", "X64"], "name": "Phase checks / quality (lint)",
                "created_at": "2026-01-01T00:00:00Z", "started_at": "2026-01-01T00:00:10Z",
                "completed_at": "2026-01-01T00:01:10Z",
            }
            jf = td_p / "job.json"
            jf.write_text(json.dumps(job))
            rs_cls = run_json(["ci", "migration", "classify-job", "--input", str(jf)])
            self.assertEqual(rs_cls["pool"], "linux-x64")
            self.assertEqual(rs_cls["row"], "lint")
            self.assertEqual(rs_cls["stage"], "checks")

            vals = [10, 20, 30, 40, 100]
            vf = td_p / "vals.json"
            vf.write_text(json.dumps(vals))
            rs_dist = run_json(["ci", "migration", "distribution", "--input", str(vf)])
            self.assertEqual(rs_dist, [5, 30, 100, 100])

            mat = {"os": ["linux", "macos"], "arch": ["x64", "arm64"]}
            mf = td_p / "mat.json"
            mf.write_text(json.dumps(mat))
            self.assertEqual(len(run_json(["ci", "migration", "expand-matrix", "--input", str(mf)])), 4)

    def test_06_checks_admission_fork_isolation_differential(self):
        catalog = run_json(["ci", "migration", "checks-catalog", "--repo-root", str(ROOT)])
        self.assertEqual(len(catalog["rows"]), 19)
        self.assertEqual(sum(len(r["checkpoints"]) for r in catalog["rows"]), 80)
        self.assertEqual(len(catalog["pools"]), 7)

        sbs = run_json(["ci", "migration", "parity-side-by-side", "--repo-root", str(ROOT)])
        self.assertEqual(sbs["comparisons"], 128)
        self.assertEqual(sbs["mismatches"], [])
        self.assertTrue(sbs["shadow_checks_disjoint"])
        self.assertTrue(sbs["preview_check_disjoint"])

        sample = run_json(["ci", "migration", "parity-verify-sample-repo"])
        self.assertTrue(sample["rollback_v2_to_v1_verified"])
        self.assertTrue(sample["tamper_rejected"])
        self.assertFalse(sample["canary_leaked"])
        self.assertEqual(sample["missing"], [])

        with tempfile.TemporaryDirectory(prefix="pcr01-chk-") as td:
            td_p = Path(td)
            # Missing head_repo_id / base_repo_id must fail closed in Rust.
            missing_ev = {
                "event_name": "pull_request",
                "pr_number": 1,
                "run_id": 1,
                "run_attempt": 1,
                "changed_paths": ["crates/cli/src/main.rs"],
            }
            mf = td_p / "missing.json"
            mf.write_text(json.dumps(missing_ev))
            run_cli(["ci", "migration", "checks-evaluate", "--system", "github", "--event", str(mf)], expect_ok=False)

            # Unknown --system must be rejected.
            valid_ev = dict(missing_ev, head_repo_id=42, base_repo_id=42)
            vf = td_p / "valid.json"
            vf.write_text(json.dumps(valid_ev))
            run_cli(["ci", "migration", "checks-evaluate", "--system", "banana", "--event", str(vf)], expect_ok=False)

            # Malformed upstream_dependencies must fail closed.
            bad_up = dict(valid_ev, event_name="push", ref="refs/heads/main", upstream_dependencies="failed")
            buf = td_p / "bad_up.json"
            buf.write_text(json.dumps(bad_up))
            run_cli(["ci", "migration", "checks-evaluate", "--system", "tix", "--event", str(buf)], expect_ok=False)

            # Missing checks-compare-logs fields must fail closed.
            bad_cmp = td_p / "bad_cmp.json"
            bad_cmp.write_text(json.dumps({"suite": "profile"}))
            run_cli(["ci", "migration", "checks-compare-logs", "--input", str(bad_cmp)], expect_ok=False)

            # Fork PR denied; same-repo PR admitted on both github and tix.
            fork_ev = dict(missing_ev, head_repo_id=99, base_repo_id=42)
            ff = td_p / "fork.json"
            ff.write_text(json.dumps(fork_ev))
            for sys_name in ("github", "tix"):
                self.assertEqual(
                    run_json(["ci", "migration", "checks-evaluate", "--system", sys_name, "--event", str(ff)])["admitted_checks"],
                    [],
                )
                self.assertEqual(
                    run_json(["ci", "migration", "checks-evaluate", "--system", sys_name, "--event", str(vf)])["admitted_checks"],
                    ["smoke"],
                )

    def test_07_observations_and_claims_freeze_over_loopback_http(self):
        # Confirm removed CLI test hook --responses-file is rejected by production CLI.
        help_out = run_cli(["ci", "migration", "claims-freeze", "--help"]).stdout
        self.assertNotIn("--responses-file", help_out)

        pin = dict(repository="example/repo", head="a" * 40, tree="b" * 40, policy_sha256="d" * 64)
        checks = [{"check_id": "job-0", "kind": "command", "argv": ["true"]}]
        plan = dict(pin, checks=checks, execution={"image": "sha256:" + "e" * 64, "devcontainer": {"platform": "linux/arm64"}})
        req = dict(pin, project="dev", ticket="issue", revision=1, checks=checks, plan_sha256=canonical_digest(plan))
        req_id = canonical_digest(req)
        req["request_id"] = req_id
        op = f"{req_id}.0"
        job_id = sha256(f'ci-run:{json.dumps(op)}:1'.encode()).hexdigest()
        attempt_row = {"check_id": "job-0", "attempt": 1, "run_id": job_id, "state": "timeout", "generation": 1, "listener_claimed": 1}
        dispatch = {"checks": [dict(attempt_row, operation_id=op)]}

        route = f"/tasks/issue/ci/requests/{req_id}"
        routes = {
            route: req,
            route + "/plan": plan,
            route + "/dispatch": [dispatch, dispatch],
            route + "/attempts?limit=50": {"attempts": [attempt_row], "next_cursor": None},
        }
        lock = threading.Lock()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                with lock:
                    entry = routes.get(self.path)
                    if entry is None:
                        self.send_response(404)
                        self.end_headers()
                        return
                    if isinstance(entry, list):
                        if not entry:
                            self.send_response(500)
                            self.end_headers()
                            return
                        payload = entry.pop(0)
                    else:
                        payload = entry
                body = json.dumps(payload).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt, *args):
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base_url = f"http://127.0.0.1:{port}"
            with tempfile.TemporaryDirectory(prefix="pcr01-obs-") as td:
                td_p = Path(td).resolve()
                os.chmod(td_p, 0o700)
                inv_out = td_p / "inv.jsonl"
                rs_freeze = run_json([
                    "ci", "migration", "claims-freeze",
                    "--project", "dev",
                    "--ticket", "issue",
                    "--request", req_id,
                    "--http-base-url", base_url,
                    "--output", str(inv_out),
                ])
                self.assertEqual(len(rs_freeze["pins"]), 1)
                self.assertEqual(rs_freeze["sha256"], sha256(inv_out.read_bytes()).hexdigest())
                self.assertEqual(os.stat(inv_out).st_mode & 0o077, 0)

                run_cli([
                    "ci", "migration", "claims-freeze",
                    "--project", "dev",
                    "--ticket", "issue",
                    "--request", req_id,
                    "--http-base-url", base_url,
                    "--output", str(inv_out),
                ], expect_ok=False)

                snap = td_p / "snap"
                snap.mkdir()
                (snap / "shadow-events.jsonl").write_text("")
                (snap / "shadow-costs.jsonl").write_text("")
                rs_obs = run_json(["ci", "migration", "observations", str(inv_out), str(snap), rs_freeze["sha256"]])
                self.assertEqual(rs_obs["expected"], 1)
                self.assertEqual(rs_obs["missing"], 1)
                self.assertEqual(rs_obs["invalid"], 0)
                self.assertEqual(rs_obs["complete_chains"], 0)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


def main():
    global TIX_BIN
    parser = argparse.ArgumentParser()
    parser.add_argument("--tix-bin", default=None)
    args, rest = parser.parse_known_args()
    TIX_BIN = resolve_tix_bin(args.tix_bin)
    unittest.main(argv=[sys.argv[0], *rest])


if __name__ == "__main__":
    main()
