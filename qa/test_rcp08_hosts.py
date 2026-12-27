#!/usr/bin/env python3
"""Live SQLite (native) and local workerd host parity tests for RCP-08.

Covers live host task readback, resumable SQLite workflow-reconciliation ledger
scanning across restarts, queue-watcher state persistence across restarts,
read-only ontology batch restart-retry status inspection, bridge conformance
self-check, and shadow gate evaluation against live hosts.

Note: duplicate delivery payload-conflict rejection, webhook HMAC verification,
lost-reply supersession, and cancelled stop acknowledgements are tested in
`crates/ci-ops/tests/{bridge_conformance,driver_and_ops}.rs`.
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from run import ROOT, native, suite_worker
from signing import OPERATOR, build_signer
from slot2_exact_claim import BUILDER, signed

PROJECT = "/projects/rcp08-ops"


def run_json(argv):
    proc = subprocess.run(argv, text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        raise AssertionError(f"command failed ({proc.returncode}): {argv}\n{proc.stderr}\n{proc.stdout}")
    return json.loads(proc.stdout)


def exercise(origin, signer, tix_bin):
    def send(method, route, body=None, *, actor=1, expect=200):
        return signed(origin, signer, method, PROJECT + route, body, actor=actor, expect=expect)

    # 1. Bootstrap project & grant builder read/write/claim scope.
    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    send("POST", "/grants", {
        "id": "rcp08-task-grant", "parent_id": "root-task", "recipient": BUILDER,
        "branch": "/task/rcp08/", "actions": ["claim", "read", "write"],
    }, expect=201)

    # 2. Create two tasks (one for duplicate/lost-reply/supersede, one for restart/reconcile).
    for tid in ("rcp08-t1", "rcp08-t2"):
        send("POST", "/nodes", {
            "id": tid, "title": f"RCP-08 {tid}", "path": f"/task/rcp08/{tid}/",
            "document": {"affected": {"files": ["crates/ci-ops/src/lib.rs"]}},
        }, expect=201)

    # Confirm idempotent readback and claim state on live host.
    first_view = send("GET", "/tasks/rcp08-t1/status", actor=2)
    second_view = send("GET", "/tasks/rcp08-t1/status", actor=2)
    assert first_view["id"] == "rcp08-t1"
    rev = first_view.get("work_revision", first_view.get("revision", 1))
    assert rev == second_view.get("work_revision", second_view.get("revision", 1))

    # Exercise duplicate task creation refusal (conflict) on the live host.
    dup_res = send("POST", "/nodes", {
        "id": "rcp08-t1", "title": "RCP-08 rcp08-t1 duplicate", "path": "/task/rcp08/rcp08-t1/",
        "document": {"affected": {"files": ["crates/ci-ops/src/lib.rs"]}},
    }, expect=409)
    assert dup_res is not None

    with TemporaryDirectory(prefix="rcp08-host-") as tmp_s:
        tmp = Path(tmp_s).resolve()
        os.chmod(tmp, 0o700)

        # 3. Rust `tix pool reconcile scan` against live host views (resuming across restart!).
        items = [
            {"task": "rcp08-t1", "revision": rev,
             "workflow_digest": "a" * 64, "state": "open"},
            {"task": "rcp08-t2", "revision": 1,
             "workflow_digest": "a" * 64, "state": "open"},
        ]
        # Fetch live unpinned workflow readback from host.
        wf1 = send("GET", "/tasks/rcp08-t1/workflow", actor=2)
        wf2 = send("GET", "/tasks/rcp08-t2/workflow", actor=2)
        views = {"rcp08-t1": wf1, "rcp08-t2": wf2}

        ledger = tmp / "ledger.sqlite3"
        items_path = tmp / "items.json"
        views_path = tmp / "views.json"
        items_path.write_text(json.dumps(items))
        views_path.write_text(json.dumps(views))

        # Page 1.
        p1 = run_json([
            tix_bin, "pool", "reconcile", "scan",
            "--ledger", str(ledger), "--origin", origin, "--project", "rcp08-ops",
            "--inventory-id", "rcp08-inv-1", "--items", str(items_path),
            "--views", str(views_path), "--page-size", "1",
        ])
        assert p1["cursor"] == 1
        assert p1["observations"][0]["task"] == "rcp08-t1"
        assert p1["observations"][0]["status"] == "skipped_unpinned"
        assert (os.stat(ledger).st_mode & 0o077) == 0

        # Restart simulation: new process resumes page 2 cleanly.
        p2 = run_json([
            tix_bin, "pool", "reconcile", "scan",
            "--ledger", str(ledger), "--origin", origin, "--project", "rcp08-ops",
            "--inventory-id", "rcp08-inv-1", "--items", str(items_path),
            "--views", str(views_path), "--page-size", "1",
        ])
        assert p2["cursor"] == 0
        assert p2["observations"][0]["task"] == "rcp08-t2"

        # 4. Queue watcher state recovery across restart using live task IDs.
        qw_state = tmp / "qw-state.json"
        scope = [origin, "rcp08-ops", BUILDER]
        acc_file = tmp / "acc.json"
        acc_file.write_text(json.dumps({"rcp08-t1": 1_000_000_000}))
        alerts = []
        for ts in (1000, 1600, 2200, 2800):
            rows_file = tmp / f"qw-{ts}.json"
            rows_file.write_text(json.dumps([{
                "id": "rcp08-t1", "eligible": True, "next_action": "claim", "blockers": [],
                "lease": None, "resumable": False, "observed_at": ts,
                "work_revision": rev, "node_version": 1,
                "downstream_count": 1, "role": "builder",
            }]))
            cmd = [
                tix_bin, "ci", "bridge", "queue-watcher-poll",
                "--state", str(qw_state), "--rows", str(rows_file), "--accepted", str(acc_file),
                "--seconds", "1800", "--observations", "3", "--max-gap", "660",
            ]
            for s in scope:
                cmd.extend(["--scope", s])
            res = run_json(cmd)
            alerts.extend(res["alerts"])
        assert len(alerts) == 1
        assert alerts[0]["evidence"]["id"] == "rcp08-t1"

        # 5. Ontology batch coordinator interrupted-attempt restart recovery.
        ont_repo = tmp / "ont-repo"
        (ont_repo / "docs/ontology").mkdir(parents=True)
        git_env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.org",
            "GIT_COMMITTER_NAME": "Fixture",
            "GIT_COMMITTER_EMAIL": "fixture@example.org",
        }
        def ont_git(*args):
            return subprocess.check_output(
                ["git", "-C", str(ont_repo), *args],
                text=True,
                env=git_env,
            ).strip()
        ont_git("init", "-q")
        (ont_repo / "docs/ontology/specification.ttl").write_text(
            "<urn:tixology:repo:s> <http://www.w3.org/2000/01/rdf-schema#label> \"A\" .\n"
        )
        ont_git("add", ".")
        ont_git("-c", "commit.gpgsign=false", "commit", "-qm", "base")
        commit_a = ont_git("rev-parse", "HEAD")
        (ont_repo / "docs/ontology/specification.ttl").write_text(
            "<urn:tixology:repo:s> <http://www.w3.org/2000/01/rdf-schema#label> \"C\" .\n"
        )
        ont_git("add", ".")
        ont_git("-c", "commit.gpgsign=false", "commit", "-qm", "next")
        commit_c = ont_git("rev-parse", "HEAD")

        coord = tmp / "coord"
        coord.mkdir(mode=0o700)
        receipt = coord / "receipt.json"
        receipt.write_text(json.dumps({"last_verified": commit_a, "attempt": commit_c}))
        os.chmod(receipt, 0o600)
        st = run_json([
            tix_bin, "ontology", "batch", "status",
            "--state-dir", str(coord), "--repo", str(ont_repo), "--tip", commit_c, "--now", "2000",
        ])
        assert st["reason"] == "retry"
        assert st["active"] is None

        # 6. Bridge conformance self-check & shadow gate neutral report.
        conf = run_json([tix_bin, "ci", "bridge", "conformance"])
        assert conf["ok"] is True
        checks_file = tmp / "checks.json"
        checks_file.write_text(json.dumps([
            {"check_id": "unit", "required": 1, "state": "passed"},
            {"check_id": "opt", "required": 0, "state": "failed"},
        ]))
        gate = run_json([tix_bin, "ci", "shadow", "evaluate-gate", "--input", str(checks_file)])
        assert gate["passed"] is True
        assert gate["conclusion"] == "neutral"

        # 7. Confirm unimplemented ontology batch tick refuses cleanly without mutating receipt.json.
        batch_proc = subprocess.run([
            tix_bin, "ontology", "batch", "tick",
            "--state-dir", str(coord), "--repo", str(ont_repo), "--tip", "d" * 40, "--now", "2001",
        ], text=True, capture_output=True, check=False)
        assert batch_proc.returncode != 0
        assert json.loads(receipt.read_text())["attempt"] == commit_c


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("native", "workerd"), required=True)
    parser.add_argument("--tix-bin", required=True)
    parser.add_argument("--native", dest="native_bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    args = parser.parse_args()

    tix_bin = str(Path(args.tix_bin).resolve())
    signer = args.signer or build_signer()
    with TemporaryDirectory(prefix=f"rcp08-{args.host}-", dir=ROOT) as tmp_s:
        state = Path(tmp_s)
        runner = (
            native(state, executable=args.native_bin.resolve() if args.native_bin else None)
            if args.host == "native"
            else suite_worker()(state, config=args.worker_config)
        )
        with runner as origin:
            exercise(origin, signer, tix_bin)
    print(f"rcp08 host parity ({args.host}): ok")


if __name__ == "__main__":
    main()
