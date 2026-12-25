#!/usr/bin/env python3
"""Differential Python-vs-Rust parity tests for RCP-08 (`tix ci`, `tix ontology`, `tix pool`)."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TIX_BIN = None


def run_json(argv, *, cwd=None):
    proc = subprocess.run(argv, cwd=cwd, text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        raise AssertionError(f"command failed ({proc.returncode}): {argv}\nstderr={proc.stderr}\nstdout={proc.stdout}")
    return json.loads(proc.stdout)


class Rcp08ParityTests(unittest.TestCase):
    def setUp(self):
        assert TIX_BIN is not None, "TIX_BIN must be set"
        self.tix = str(Path(TIX_BIN).resolve())

    def test_release_bump_matches_python(self):
        sys.path.insert(0, str(ROOT / ".github/scripts"))
        import release
        for ver, msgs in [
            ((1, 2, 3), ["fix(cli): keep profile"]),
            ((1, 2, 3), ["feat(cli): add ops"]),
            ((1, 2, 3), ["feat(cli)!: break flags"]),
            ((1, 2, 3), ["chore: clean\n\nBREAKING CHANGE: incompatible"]),
            ((0, 9, 4), ["docs: update"]),
        ]:
            py_next = "v" + ".".join(map(str, release.bump(ver, msgs)))
            cmd = [self.tix, "ci", "release", "bump", "--version", ".".join(map(str, ver))]
            for m in msgs:
                cmd.extend(["--message", m])
            rs_next = run_json(cmd)["next"]
            self.assertEqual(rs_next, py_next)

    def test_beads_digest_matches_python(self):
        sys.path.insert(0, str(ROOT / "integrations/beads-sync"))
        import sync
        domain = "tixology:mirror:beads:v1"
        parts = ["https://tix.dev.epiphytic.org", "tixology", "plan-123"]
        py_digest = sync.digest((domain + "\0").encode(), *parts)
        cmd = [self.tix, "ci", "bridge", "beads-digest", "--domain", domain]
        for p in parts:
            cmd.extend(["--part", p])
        rs_digest = run_json(cmd)["digest"]
        self.assertEqual(rs_digest, py_digest)

    def test_queue_watcher_state_and_alert_parity_with_python(self):
        sys.path.insert(0, str(ROOT / "integrations/queue-watcher"))
        import watcher
        with tempfile.TemporaryDirectory(prefix="rcp08-qw-") as tmp_s:
            tmp = Path(tmp_s).resolve()
            state_path = tmp / "state.json"
            scope = ["https://tix.example", "proj", "npub1abc"]
            rules = watcher.Rules(seconds=1800, observations=3, max_gap=660)
            accepted = {"task-1": 1_000_000_000}
            acc_file = tmp / "accepted.json"
            acc_file.write_text(json.dumps(accepted))

            # Poll 1 & 2 with Python, Poll 3 & 4 with Rust sharing exact state file!
            py_state = {}
            for t in (1000, 1600):
                row = {
                    "id": "task-1", "eligible": True, "next_action": "claim", "blockers": [],
                    "lease": None, "resumable": False, "observed_at": t,
                    "work_revision": 2, "node_version": 5, "downstream_count": 3, "role": "builder",
                }
                alerts = watcher.poll(py_state, [row], accepted, lambda e: "Model unavailable. Ask the operator to check eligibility and capacity.", rules)
                self.assertEqual(alerts, [])
            state_path.write_text(json.dumps({"scope": scope, "tasks": py_state}))
            os.chmod(state_path, 0o600)

            rs_alerts_all = []
            for t in (2200, 2800):
                rows_file = tmp / f"rows-{t}.json"
                rows_file.write_text(json.dumps([{
                    "id": "task-1", "eligible": True, "next_action": "claim", "blockers": [],
                    "lease": None, "resumable": False, "observed_at": t,
                    "work_revision": 2, "node_version": 5, "downstream_count": 3, "role": "builder",
                }]))
                cmd = [
                    self.tix, "ci", "bridge", "queue-watcher-poll",
                    "--state", str(state_path),
                    "--rows", str(rows_file),
                    "--accepted", str(acc_file),
                    "--seconds", "1800", "--observations", "3", "--max-gap", "660",
                ]
                for s in scope:
                    cmd.extend(["--scope", s])
                res = run_json(cmd)
                rs_alerts_all.extend(res["alerts"])

            self.assertEqual(len(rs_alerts_all), 1)
            ev = rs_alerts_all[0]["evidence"]
            self.assertEqual(ev["id"], "task-1")
            self.assertEqual(ev["ready_span_seconds"], 1800)
            self.assertEqual(ev["samples"], 4)
            self.assertEqual(ev["acceptance_age_seconds"], 1800)
            self.assertEqual(os.stat(state_path).st_mode & 0o077, 0)

    def test_bridge_conformance_cli_and_release_self_checks(self):
        conf = run_json([self.tix, "ci", "bridge", "conformance"])
        self.assertTrue(conf["ok"])
        self.assertEqual(len(conf["reports"]), 3)
        for rep in conf["reports"]:
            self.assertTrue(rep["passed"])
            self.assertEqual(len(rep["results"]), 8)
        self.assertTrue(run_json([self.tix, "ci", "release", "prepare-self-check", "--mode", "prepare"])["ok"])
        self.assertTrue(run_json([self.tix, "ci", "release", "publish-self-check", "--mode", "publish"])["ok"])

    def test_convert_preview_and_image_pins(self):
        res = run_json([self.tix, "ci", "convert", "preview", "--repo", str(ROOT)])
        self.assertFalse(res["active"])
        self.assertGreater(len(res["files"]), 0)
        self.assertGreater(len(res["jobs"]), 0)
        with tempfile.TemporaryDirectory(prefix="rcp08-img-") as tmp_s:
            cf = Path(tmp_s) / "Containerfile"
            cf.write_text(f"FROM ubuntu:22.04@sha256:{'a' * 64}\n")
            out = run_json([self.tix, "ci", "images", "validate-pins", str(cf)])
            self.assertTrue(out["ok"])
            self.assertEqual(len(out["pins"]), 1)

    def test_ontology_batch_and_merge_preview_parity(self):
        with tempfile.TemporaryDirectory(prefix="rcp08-ont-") as tmp_s:
            tmp = Path(tmp_s).resolve()
            coord = tmp / "coord"
            coord.mkdir(mode=0o700)
            tip = "1" * 40
            st = run_json([
                self.tix, "ontology", "batch", "status",
                "--state-dir", str(coord), "--tip", tip, "--now", "1000",
            ])
            self.assertEqual(st["reason"], "initial")
            self.assertEqual(st["main"], tip)

            # Real Git repo 3-way history.ttl union merge preview.
            repo = tmp / "repo"
            (repo / "docs/ontology").mkdir(parents=True)
            def git(*args):
                return subprocess.check_output(
                    ["git", "-C", str(repo), *args],
                    text=True,
                    env={**os.environ, "GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@e.org",
                         "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@e.org"},
                ).strip()
            git("init", "-q")
            spec = "<urn:tixology:repo:s> <http://www.w3.org/2000/01/rdf-schema#label> \"S\" .\n"
            hist0 = "<urn:tixology:repo:history> <urn:tixology:repo:includes> <urn:tixology:repo:p1> .\n"
            (repo / "docs/ontology/specification.ttl").write_text(spec)
            (repo / "docs/ontology/history.ttl").write_text(hist0)
            git("add", ".")
            git("-c", "commit.gpgsign=false", "commit", "-qm", "base")
            base = git("rev-parse", "HEAD")

            git("checkout", "-qb", "left")
            (repo / "docs/ontology/history.ttl").write_text(
                hist0 + "<urn:tixology:repo:history> <urn:tixology:repo:includes> <urn:tixology:repo:p2> .\n"
            )
            git("add", ".")
            git("-c", "commit.gpgsign=false", "commit", "-qm", "left")
            left = git("rev-parse", "HEAD")

            git("checkout", "-qb", "right", base)
            (repo / "docs/ontology/history.ttl").write_text(
                hist0 + "<urn:tixology:repo:history> <urn:tixology:repo:includes> <urn:tixology:repo:p3> .\n"
            )
            git("add", ".")
            git("-c", "commit.gpgsign=false", "commit", "-qm", "right")
            right = git("rev-parse", "HEAD")

            rs_prev = run_json([self.tix, "ontology", "merge-preview", "--repo", str(repo), left, right])
            self.assertEqual(rs_prev["status"], "review_required")
            self.assertEqual(rs_prev["merge_base"], base)

    def test_pool_roster_scheduler_guard_and_sqlite_reconcile_interop(self):
        sys.path.insert(0, str(ROOT / "deploy"))
        sys.path.insert(0, str(ROOT / "integrations/native-pool"))
        import builder_roster
        import scheduler_guard
        import importlib.util
        spec = importlib.util.spec_from_file_location("wf_reconcile", ROOT / "deploy/workflow-reconcile.py")
        wf_rec = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(wf_rec)

        with tempfile.TemporaryDirectory(prefix="rcp08-pool-") as tmp_s:
            pool = Path(tmp_s).resolve()
            os.chmod(pool, 0o700)
            (pool / "slot-1").mkdir(mode=0o700)
            (pool / "scheduler-anchors").mkdir(mode=0o700)
            anchor_file = pool / "scheduler-anchors/slot-1.json"
            anchor_file.write_text(json.dumps(scheduler_guard.GENESIS))
            os.chmod(anchor_file, 0o600)

            self.assertEqual(builder_roster.builder_numbers(pool), range(1, 4))
            rs_roster = run_json([self.tix, "pool", "roster", "slots", str(pool)])
            self.assertEqual(rs_roster["builder_capacity"], 3)
            self.assertTrue(scheduler_guard.guardian_owns(pool / "slot-1"))
            self.assertTrue(run_json([self.tix, "pool", "scheduler-guard", "owns", str(pool / "slot-1")])["guardian_owns"])

            # Python writes page 1 of SQLite ledger, Rust resumes page 2 seamlessly!
            ledger = pool / "reconcile.sqlite3"
            items = [
                {"task": "t1", "revision": 1, "workflow_digest": "a" * 64, "state": "open", "required_event": "b" * 64},
                {"task": "t2", "revision": 1, "workflow_digest": "a" * 64, "state": "open"},
            ]
            views = {
                "t1": {
                    "work_revision": 1,
                    "workflow": {"digest": "a" * 64, "state": "open"},
                    "receipts": [{"event_id": "b" * 64, "to_state": "open", "work_revision": 1, "workflow_digest": "a" * 64, "sequence": 1}],
                },
                "t2": None,
            }
            p1 = wf_rec.scan(ledger, "https://tix.example", "proj", "inv-1", items, 1, lambda t: views.get(t))
            self.assertEqual(p1["cursor"], 1)
            self.assertEqual(p1["observations"][0]["status"], "preview_match")

            items_file = pool / "items.json"
            views_file = pool / "views.json"
            items_file.write_text(json.dumps(items))
            views_file.write_text(json.dumps(views))
            p2 = run_json([
                self.tix, "pool", "reconcile", "scan",
                "--ledger", str(ledger),
                "--origin", "https://tix.example",
                "--project", "proj",
                "--inventory-id", "inv-1",
                "--items", str(items_file),
                "--views", str(views_file),
                "--page-size", "1",
            ])
            self.assertEqual(p2["cursor"], 0)
            self.assertEqual(p2["observations"][0]["status"], "skipped_unavailable")


def main():
    global TIX_BIN
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tix-bin", required=True)
    args, rest = parser.parse_known_args()
    TIX_BIN = args.tix_bin
    unittest.main(argv=[sys.argv[0], *rest])


if __name__ == "__main__":
    main()
