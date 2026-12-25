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

    def test_ontology_digest_blank_node_and_profile_parity(self):
        import struct
        with tempfile.TemporaryDirectory(prefix="rcp08-ont-dig-") as tmp_s:
            tmp = Path(tmp_s).resolve()
            (tmp / "docs/ontology").mkdir(parents=True)
            spec_bytes = b'<urn:s> <urn:p> [ <urn:a> "1" ] , [ <urn:b> "2" ] .\n'
            rel = "docs/ontology/specification.ttl"
            (tmp / rel).write_bytes(spec_bytes)

            # Exact Python binary manifest wire format from repository_ontology_sync.py:240-243.
            encoded_path = rel.encode("utf-8")
            wire = (
                b"tixology-repository-manifest-v1\n"
                + struct.pack(">I", 1)
                + struct.pack(">I", len(encoded_path))
                + encoded_path
                + sha256(spec_bytes).digest()
            )
            expected_manifest_sha = sha256(wire).hexdigest()
            # Canonical N-Triples with two distinct blank-node components sorted lexicographically.
            expected_canon = (
                b'<urn:s> <urn:p> _:c0b0 .\n'
                b'<urn:s> <urn:p> _:c1b0 .\n'
                b'_:c0b0 <urn:a> "1" .\n'
                b'_:c1b0 <urn:b> "2" .\n'
            )
            expected_graph_sha = sha256(expected_canon).hexdigest()

            r1 = run_json([self.tix, "ontology", "digest", "--repo", str(tmp), "--family", "specification"])
            r2 = run_json([self.tix, "ontology", "digest", "--repo", str(tmp), "--family", "specification"])
            self.assertEqual(r1["graph_sha256"], r2["graph_sha256"])
            self.assertEqual(r1["manifest_profile"], "tixology-repository-manifest-v1")
            self.assertEqual(r1["graph_profile"], "tixology-canonical-graph-v1")
            self.assertEqual(r1["manifest_sha256"], expected_manifest_sha)
            self.assertEqual(r1["graph_sha256"], expected_graph_sha)

            # Direct runtime comparison against pinned rdflib==7.4.0 when available
            # (incl. 3-node multi-permutation blank-node graphs carrying \t, \n, \r, \u0001).
            import itertools
            sys.path.insert(0, str(ROOT / "deploy/cloudflare"))
            sys.path.insert(0, str(ROOT / "integrations/agent-turn/scripts"))
            try:
                import repository_ontology_sync as ros
            except ImportError:
                ros = None
            if ros is not None:
                cases = [
                    ("list", b"<urn:s> <urn:p> ( 1 2 3 ) .\n"),
                    ("sym", b"_:a <urn:r> _:b . _:b <urn:r> _:a .\n"),
                    ("tab", b'<urn:s> <urn:p> "a\\tb" .\n'),
                ]
                for lit_name, lit in [
                    ("tab", r'"a\tb"'),
                    ("nl", r'"a\nb"'),
                    ("cr", r'"a\rb"'),
                    ("ctrl1", r'"a\u0001b"'),
                ]:
                    for idx, perm in enumerate(itertools.permutations(["a", "b", "c"])):
                        body = (
                            f"_:{perm[0]} <urn:e> _:{perm[1]} .\n"
                            f"_:{perm[1]} <urn:e> _:{perm[2]} .\n"
                            f"_:{perm[2]} <urn:v> {lit} .\n"
                            f'_:{perm[0]} <urn:v> "x" .\n'
                        ).encode("utf-8")
                        cases.append((f"bn3-{lit_name}-{idx}", body))
                for name, body in cases:
                    (tmp / rel).write_bytes(body)
                    py_m = ros.source_manifest("specification", {rel: body})
                    got = run_json([self.tix, "ontology", "digest", "--repo", str(tmp), "--family", "specification"])
                    self.assertEqual(got["manifest_sha256"], py_m.manifest_sha256, f"manifest mismatch for {name}")
                    self.assertEqual(got["graph_sha256"], py_m.graph_sha256, f"graph mismatch for {name}")
            else:
                for name, body, want_graph_sha in [
                    ("list", b"<urn:s> <urn:p> ( 1 2 3 ) .\n", "a5c2cfb27c17b01f440f8b71c694fa04225ba9b0902de497e9cc165fa614529a"),
                    ("sym", b"_:a <urn:r> _:b . _:b <urn:r> _:a .\n", "e2147f1666eb57609ae4c5ea920dbfae90941c5cc5a8aa4b0dc8a1e7a510fce2"),
                    ("tab", b'<urn:s> <urn:p> "a\\tb" .\n', "f9e1ed47ecc228dfc0ab5aa49613633bf7ce698d01e240d4a0ff71d6386b1295"),
                ]:
                    (tmp / rel).write_bytes(body)
                    got = run_json([self.tix, "ontology", "digest", "--repo", str(tmp), "--family", "specification"])
                    self.assertEqual(got["graph_sha256"], want_graph_sha, f"mismatch for {name}")

            # Orphan unimported module is excluded; missing imported module fails closed.
            (tmp / "docs/ontology/specification").mkdir(exist_ok=True)
            (tmp / rel).write_bytes(spec_bytes)
            (tmp / "docs/ontology/specification/orphan.ttl").write_bytes(b'<urn:o> <urn:p> "orphan" .\n')
            with_orphan = run_json([self.tix, "ontology", "digest", "--repo", str(tmp), "--family", "specification"])
            self.assertEqual(with_orphan["manifest_sha256"], expected_manifest_sha)
            self.assertEqual(with_orphan["graph_sha256"], expected_graph_sha)

            (tmp / rel).write_bytes(
                b'<urn:s> <http://www.w3.org/2002/07/owl#imports> <https://github.com/Epiphytic/tixology/blob/main/docs/ontology/specification/missing.ttl> .\n'
            )
            miss_proc = subprocess.run(
                [self.tix, "ontology", "digest", "--repo", str(tmp), "--family", "specification"],
                text=True, capture_output=True, check=False,
            )
            self.assertNotEqual(miss_proc.returncode, 0)

    def test_pool_supervision_scheduler_guard_unsorted_and_unicode_plugin_parity(self):
        sys.path.insert(0, str(ROOT / "deploy/hourly-build-check"))
        sys.path.insert(0, str(ROOT / "integrations/native-pool"))
        import held_alias_policy
        import scheduler_guard
        import supervision

        with tempfile.TemporaryDirectory(prefix="rcp08-p2-") as tmp_s:
            tmp = Path(tmp_s).resolve()
            os.chmod(tmp, 0o700)

            # 1. Python-format supervision snapshot with unverified claim and missing slot.
            snap = {
                "configured_slots": ["slot-1", "slot-2"],
                "sampled_at": 1000.0,
                "slots": [{
                    "slot": "slot-1",
                    "host_state": "live",
                    "scope_verified": True,
                    "active_claim": True,
                    "binding": {
                        "origin": "https://tix.dev.epiphytic.org",
                        "project": "tixology",
                        "ticket": "t-1",
                        "signer": "a" * 64,
                        "generation": "b" * 64,
                        "claim": "c" * 64,
                    },
                    "signed": None,
                    "ready": [],
                }],
                "queue": {"state": "unknown"},
            }
            snap_file = tmp / "snap.json"
            snap_file.write_text(json.dumps(snap))
            py_sup = supervision.assess(snap, 1000.0)
            rs_sup = run_json([self.tix, "pool", "supervise", "assess", "--snapshot", str(snap_file), "--now", "1000"])
            self.assertEqual(rs_sup["state"], py_sup["state"])
            self.assertFalse(rs_sup["healthy"])
            self.assertEqual(len(rs_sup["issues"]), len(py_sup["issues"]))

            # 1b. Mutated malformed snapshots never report healthy (reject or unresolved).
            healthy_slot = {
                "slot": "slot-1",
                "host_state": "live",
                "scope_verified": True,
                "active_claim": True,
                "binding": {
                    "origin": "https://tix.dev.epiphytic.org",
                    "project": "tixology",
                    "ticket": "t-1",
                    "signer": "a" * 64,
                    "generation": "b" * 64,
                    "claim": "c" * 64,
                },
                "signed": {
                    "id": "t-1",
                    "claimant": "a" * 64,
                    "generation": "b" * 64,
                    "status": "claimed",
                    "expires_at": 1500,
                },
                "owner": "a" * 64,
                "host": {"pid": 4242, "birth": 900.0},
                "operation": "build",
                "command_at": 990.0,
                "ready": [],
            }
            mutations = [
                ("role_work_bool", {**healthy_slot, "role_work": True}),
                ("outstanding_roles_obj", {**healthy_slot, "outstanding_roles": {"a": 1}}),
                ("empty_slot_obj", {}),
                ("slot_string", "not-an-object"),
                ("binding_string", {**healthy_slot, "binding": "not-an-object"}),
                ("float_expires_at", {**healthy_slot, "signed": {**healthy_slot["signed"], "expires_at": 1500.5}}),
                ("outstanding_roles_null", {**healthy_slot, "outstanding_roles": None}),
                ("ready_non_string", {**healthy_slot, "ready": [{"a": 1}]}),
            ]
            for name, bad_slot in mutations:
                bad_snap = {
                    "configured_slots": ["slot-1"],
                    "sampled_at": 1000.0,
                    "slots": [bad_slot],
                    "queue": {"state": "unknown"},
                }
                bad_file = tmp / f"bad-{name}.json"
                bad_file.write_text(json.dumps(bad_snap))
                proc = subprocess.run(
                    [self.tix, "pool", "supervise", "assess", "--snapshot", str(bad_file), "--now", "1000"],
                    text=True, capture_output=True, check=False,
                )
                if proc.returncode == 0:
                    out = json.loads(proc.stdout)
                    self.assertFalse(out.get("healthy", False), f"mutation {name} must not report healthy")
                    self.assertEqual(out.get("state"), "unresolved", f"mutation {name} must be unresolved")

            # 1c. Retry backoff reset parity against Python supervision.run_cycle (queue_complete + productive).
            def make_snap(ts, slot_row, queue=None):
                return {
                    "configured_slots": ["slot-1"],
                    "sampled_at": ts,
                    "slots": [slot_row],
                    "queue": queue or {"state": "unknown"},
                }

            fail_slot = {"slot": "slot-1", "host_state": "idle", "scope_verified": True, "active_claim": False, "ready": ["t-1"]}
            idle_slot = {"slot": "slot-1", "host_state": "idle", "scope_verified": True, "active_claim": False, "ready": []}
            def make_snap_slots(ts, slots, queue=None):
                return {
                    "configured_slots": ["slot-1"],
                    "sampled_at": ts,
                    "slots": slots,
                    "queue": queue or {"state": "unknown"},
                }
            complete_q = {
                "state": "complete",
                "source": "signed_queue_summary",
                "origin": "https://tix.dev.epiphytic.org",
                "project": "tixology",
                "scope": "/task/",
                "total": 1,
                "completed": 1,
                "remaining": 0,
                "observed_at": 5000.0,
            }
            for mode in ("queue_complete", "productive"):
                py_state_dir = tmp / f"py-cyc-{mode}"
                rs_state_dir = tmp / f"rs-cyc-{mode}"
                py_state_dir.mkdir(mode=0o700)
                rs_state_dir.mkdir(mode=0o700)
                py_sp = py_state_dir / "latest-check.json"
                rs_sp = rs_state_dir / "supervisor-state.json"
                py_res = None
                rs_res = None
                fail_slots = [] if mode == "queue_complete" else [fail_slot]
                for idx, (ts, srows, q) in enumerate([
                    (1000.0, fail_slots, None),
                    (1300.0, fail_slots, None),
                    (2200.0, fail_slots, None),
                    (5000.0, [idle_slot] if mode == "queue_complete" else [{**healthy_slot, "signed": {**healthy_slot["signed"], "expires_at": 5500}, "command_at": 4990.0}], complete_q if mode == "queue_complete" else None),
                    (6000.0, fail_slots, None),
                ]):
                    sn = make_snap_slots(ts, srows, q)
                    sn_file = tmp / "cyc-snap.json"
                    sn_file.write_text(json.dumps(sn))
                    py_res = supervision.cycle(py_state_dir, lambda s=sn: s, lambda _ctx: 0, clock=lambda t=ts: t)
                    rs_res = run_json([self.tix, "pool", "supervise", "cycle", "--state-dir", str(rs_state_dir), "--snapshot", str(sn_file), "--now", str(ts)])
                    if idx == 3:
                        self.assertEqual(py_res["state"], mode, f"python failed to reach {mode}")
                        self.assertEqual(rs_res["state"], mode, f"rust failed to reach {mode}")
                py_state = json.loads(py_sp.read_text())
                rs_state = json.loads(rs_sp.read_text())
                want_attempt = 1 if mode == "queue_complete" else 2
                want_retry = 6300.0 if mode == "queue_complete" else 6900.0
                self.assertEqual(py_state.get("attempt"), want_attempt, f"py attempt mismatch for {mode}")
                self.assertEqual(rs_state.get("attempt"), want_attempt, f"rs attempt mismatch for {mode}")
                self.assertEqual(py_state.get("retry_after"), want_retry, f"py retry_after mismatch for {mode}")
                self.assertEqual(rs_state.get("retry_after"), want_retry, f"rs retry_after mismatch for {mode}")
                self.assertEqual(rs_res["state"], py_res["state"], f"state mismatch for {mode}")

            # 1d. Hour-boundary parity: queue_complete at 6450 -> productive at 8250 -> failure at 8300 => attempt 2, retry_after 9200.
            py_hc = tmp / "py-hc"
            rs_hc = tmp / "rs-hc"
            py_hc.mkdir(mode=0o700)
            rs_hc.mkdir(mode=0o700)
            hc_q = {**complete_q, "observed_at": 6450.0}
            hc_prod = {**healthy_slot, "signed": {**healthy_slot["signed"], "expires_at": 9000}, "command_at": 8240.0}
            for ts, srows, q in [
                (6450.0, [idle_slot], hc_q),
                (8250.0, [hc_prod], None),
                (8300.0, [], None),
            ]:
                sn = make_snap_slots(ts, srows, q)
                sn_file = tmp / "hc-snap.json"
                sn_file.write_text(json.dumps(sn))
                py_hc_res = supervision.cycle(py_hc, lambda s=sn: s, lambda _ctx: 0, clock=lambda t=ts: t)
                rs_hc_res = run_json([self.tix, "pool", "supervise", "cycle", "--state-dir", str(rs_hc), "--snapshot", str(sn_file), "--now", str(ts)])
            self.assertEqual(py_hc_res["attempt"], 2)
            self.assertEqual(rs_hc_res["attempt"], 2)
            self.assertEqual(py_hc_res["retry_after"], 9200.0)
            self.assertEqual(rs_hc_res["retry_after"], 9200.0)

            # 2. Unsorted keys in scheduler_guard (value before authorization).
            slot = tmp / "slot-2"
            anchors = tmp / "scheduler-anchors"
            slot.mkdir(mode=0o700)
            anchors.mkdir(mode=0o700)
            raw_cur = '{"value":{"epoch":1},"authorization":{"sig":"ab"}}'
            cur_digest = sha256(b"tixology/agent-pool/scheduler-anchor/v1\0" + raw_cur.encode()).hexdigest()
            anchor = {"epoch": 1, "owner": "guardian", "digest": cur_digest}
            for p, content in [
                (anchors / "slot-2.json", json.dumps(anchor)),
                (slot / "guardian-owner.json", json.dumps(anchor)),
                (slot / "scheduler-owner.json", f'{{"current":{raw_cur},"staged":null}}'),
            ]:
                p.write_text(content)
                os.chmod(p, 0o600)
            self.assertTrue(scheduler_guard.guardian_owns(slot))
            rs_own = run_json([self.tix, "pool", "scheduler-guard", "owns", str(slot)])
            self.assertTrue(rs_own["guardian_owns"])

            # 3. Non-ASCII filename plugin digest parity (é.txt -> ensure_ascii=True).
            plugin = tmp / "uni-plugin"
            plugin.mkdir(mode=0o700)
            f = plugin / "é.txt"
            f.write_bytes(b"x")
            os.chmod(f, 0o600)
            py_pd = held_alias_policy.plugin_digest(plugin)
            rs_pd = run_json([self.tix, "pool", "held-alias", "plugin-digest", str(plugin)])["digest"]
            self.assertEqual(rs_pd, py_pd)

    def test_merge_preview_catches_duplicate_pr_across_imported_modules(self):
        with tempfile.TemporaryDirectory(prefix="rcp08-mp-") as tmp_s:
            repo = Path(tmp_s).resolve() / "repo"
            (repo / "docs/ontology/history").mkdir(parents=True)
            def git(*args):
                return subprocess.check_output(
                    ["git", "-C", str(repo), *args],
                    text=True,
                    env={**os.environ, "GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@e.org",
                         "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@e.org"},
                ).strip()
            git("init", "-q")
            imp = "https://github.com/Epiphytic/tixology/blob/main/docs/ontology/history/"
            root0 = f"<urn:h> <http://www.w3.org/2002/07/owl#imports> <{imp}m0.ttl> .\n"
            (repo / "docs/ontology/specification.ttl").write_text('<urn:s> <http://www.w3.org/2000/01/rdf-schema#label> "S" .\n')
            (repo / "docs/ontology/history.ttl").write_text(root0)
            (repo / "docs/ontology/history/m0.ttl").write_text('<urn:pr0> <urn:tixology:repo:number> "1" .\n')
            git("add", ".")
            git("-c", "commit.gpgsign=false", "commit", "-qm", "base")
            base = git("rev-parse", "HEAD")

            git("checkout", "-qb", "left")
            (repo / "docs/ontology/history.ttl").write_text(root0 + f"<urn:h> <http://www.w3.org/2002/07/owl#imports> <{imp}m1.ttl> .\n")
            (repo / "docs/ontology/history/m1.ttl").write_text('<urn:pr1> <urn:tixology:repo:number> "77" .\n')
            git("add", ".")
            git("-c", "commit.gpgsign=false", "commit", "-qm", "left")
            left = git("rev-parse", "HEAD")

            git("checkout", "-qb", "right", base)
            (repo / "docs/ontology/history.ttl").write_text(root0 + f"<urn:h> <http://www.w3.org/2002/07/owl#imports> <{imp}m2.ttl> .\n")
            (repo / "docs/ontology/history/m2.ttl").write_text('<urn:pr2> <urn:tixology:repo:number> "77" .\n')
            git("add", ".")
            git("-c", "commit.gpgsign=false", "commit", "-qm", "right")
            right = git("rev-parse", "HEAD")

            proc = subprocess.run(
                [self.tix, "ontology", "merge-preview", "--repo", str(repo), left, right],
                text=True, capture_output=True, check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            out = json.loads(proc.stdout)
            self.assertEqual(out["status"], "rework_required")
            self.assertEqual(out["reason"], "duplicate_pull_request_number")

    def test_pcr03_retrospective_review_artifact_and_cron_check_parity(self):
        sys.path.insert(0, str(ROOT / "deploy/hourly-build-check"))
        sys.path.insert(0, str(ROOT / "integrations/native-pool"))
        import retrospective_review
        import review_artifact
        import supervision

        with tempfile.TemporaryDirectory(prefix="pcr03-parity-") as tmp_s:
            tmp = Path(tmp_s).resolve()
            # 1. review_artifact permitted_branches parity.
            rev = tmp / "reviewer"
            rev.mkdir(mode=0o700)
            policy = rev / "implementation-branches.json"
            policy.write_text(json.dumps({"t-9": ["feat/sample-1"]}))
            os.chmod(policy, 0o600)
            py_branches = sorted(review_artifact.permitted_branches("t-9", rev))
            rs_branches = run_json([self.tix, "pool", "review-artifact", "permitted-branches", "t-9", str(rev)])["branches"]
            self.assertEqual(rs_branches, py_branches)

            # 2. retrospective_review parity with deterministic reviewer command.
            snaps = [{
                "task": "t1",
                "gaps": [],
                "events": [
                    {"kind": "command_execution", "ref": "0" * 64, "operation": "status", "attempt": "r1", "outcome": "failed", "duration_ms": 40, "time_us": 1000},
                    {"kind": "command_execution", "ref": "1" * 64, "operation": "status", "attempt": "r1", "outcome": "failed", "duration_ms": 60, "time_us": 2000},
                    {"kind": "command_execution", "ref": "2" * 64, "operation": "status", "attempt": "r1", "outcome": "success", "duration_ms": 10, "time_us": 3000},
                ],
            }]
            def py_rev(prompt):
                rows = json.loads(prompt.splitlines()[-1])
                return json.dumps([{"id": r["id"], "cause": "harness", "confidence": "high"} for r in rows]).encode()
            py_report = retrospective_review.analyze(snaps, reviewer=py_rev)
            rev_cmd = (
                f"{sys.executable} -c 'import json,sys; "
                "rows=json.loads(sys.stdin.read().splitlines()[-1]); "
                "print(json.dumps([{\"id\":r[\"id\"],\"cause\":\"harness\",\"confidence\":\"high\"} for r in rows]))'"
            )
            proc = subprocess.run(
                [self.tix, "pool", "retrospective", "review", "--reviewer-cmd", rev_cmd],
                input=json.dumps(snaps[0]) + "\n",
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(proc.stdout), py_report)

            # 3. cron-check kick_due parity.
            state = tmp / "hourly"
            state.mkdir(mode=0o700)
            req = state / "requests"
            lctl = state / "launchctl"
            lctl.write_text(f"#!/bin/sh\necho \"$2\" >> '{req}'\n")
            lctl.chmod(0o700)
            (state / "latest-check.json").write_text(json.dumps({
                "sampled_at": 120.0,
                "state": "productive",
                "verification_version": supervision.VERIFICATION_VERSION,
            }))
            r1 = subprocess.run([self.tix, "pool", "hourly", "cron-check", "--state", str(state), "--now", "600", "--launchctl", str(lctl)], check=False)
            self.assertEqual(r1.returncode, 0)
            self.assertFalse(req.exists())
            r2 = subprocess.run([self.tix, "pool", "hourly", "cron-check", "--state", str(state), "--now", "3720", "--launchctl", str(lctl)], check=False)
            self.assertEqual(r2.returncode, 0)
            self.assertEqual(len(req.read_text().splitlines()), 1)


def main():
    global TIX_BIN
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tix-bin", required=True)
    args, rest = parser.parse_known_args()
    TIX_BIN = args.tix_bin
    unittest.main(argv=[sys.argv[0], *rest])


if __name__ == "__main__":
    main()
