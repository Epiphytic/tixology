"""Profile signed retained-work recovery against disposable SQLite and workerd."""

import argparse
import importlib.util
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

from run import ROOT, native, worker

SCRIPT = ROOT / "integrations/agent-turn/scripts/review-apply.py"
sys.path.insert(0, str(SCRIPT.parent))
spec = importlib.util.spec_from_file_location("review_apply", SCRIPT)
review_apply = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review_apply)


def exercise(origin, root, cli, sample):
    project = f"review-recovery-{sample}"
    target = "review-target"
    base = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
    base.update(
        TIXOLOGY_ORIGIN=origin, TIXOLOGY_PROJECT=project, TIXOLOGY_TURN_BINARY=str(cli),
        XDG_CONFIG_HOME=str(root / "config"), XDG_STATE_HOME=str(root / "state"),
    )
    calls = []

    def client(key, *args, payload=None):
        env = {**base, "TIXOLOGY_SECRET_KEY": f"{key:064x}"}
        if payload is None:
            with patch.dict(os.environ, env, clear=True):
                return review_apply.command(*args)
        result = subprocess.run(
            [cli, *args], input=payload, text=True, capture_output=True, check=True, env=env,
            timeout=5,
        )
        return json.loads(result.stdout)

    def reviewer(*args):
        calls.append(args[0])
        return client(3, *args)

    client(1, "bootstrap")
    client(1, "request", "POST", "/nodes", "--json", "-", payload=json.dumps({
        "id": target, "path": f"/task/{target}/", "title": "Before",
        "document": {"description": "Original document", "preserve": True},
    }))
    for public, name, actions in [
        (client(2, "pubkey"), "worker", ["read", "claim", "suggest"]),
        (client(3, "pubkey"), "reviewer", ["read", "approve"]),
    ]:
        client(1, "delegate", "-", payload=json.dumps({
            "id": name, "parent_id": "root-task", "recipient": public,
            "branch": f"/task/{target}/", "actions": actions,
        }))
    claim = client(2, "claim", target, "--lease-seconds", "4" if sample == 0 else "60")
    suggestion = client(2, "suggest", "-", payload=json.dumps({
        "kind": "ticket_edit", "target_id": target, "expected_version": 1, "title": "Reviewed",
    }))
    proposal_id = suggestion["id"]
    assert suggestion["outcome"] == "pending"

    recovery = review_apply.Recovery(reviewer, root / "receipts", origin, project)
    inspected = recovery.inspect(proposal_id)
    before = time.monotonic()
    deferred = recovery.apply(proposal_id, inspected["digest"])
    initial_ms = (time.monotonic() - before) * 1000
    assert deferred["phase"] == "deferred" and deferred["outcome"] == "pending", deferred
    assert deferred["last_apply"]["http_status"] == 409
    assert client(2, "approvals", "show", proposal_id)["outcome"] == "pending"

    reads_before = len(calls)
    waiting = recovery.resume(proposal_id, wait_seconds=1)
    waiting_reads = len(calls) - reads_before
    assert waiting["phase"] == "deferred" and calls.count("approve") == 1
    if sample == 0:
        until = time.monotonic() + 8
        while client(2, "status", target)["status"] != "open":
            assert time.monotonic() < until, "lease must expire in the local fixture"
            time.sleep(0.1)
        expired = recovery.resume(proposal_id)
        assert expired["phase"] == "deferred" and expired["last_target_status"] == "open"
        assert calls.count("approve") == 1
        claim = client(2, "claim", target, "--lease-seconds", "60")
    client(2, "complete", target, "--revision", "1", "--token-file", "-", payload=claim["token"] + "\n")

    before = time.monotonic()
    settled = recovery.resume(proposal_id)
    resume_ms = (time.monotonic() - before) * 1000
    assert settled["phase"] == "settled" and settled["outcome"] == "approved", settled
    assert settled["attempts"] == 2 and len(settled["apply_conflicts"]) == 1
    assert settled["resulting_revision"] == {"id": target, "version": 2}
    assert settled["readback_verified"] and calls.count("approve") == 2
    observed = client(2, "read", target)
    assert observed["title"] == "Reviewed" and observed["version"] == 2
    assert observed["document"] == {"description": "Original document", "preserve": True}
    assert client(2, "approvals", "show", proposal_id)["outcome"] == "approved"
    return initial_ms, resume_ms, waiting_reads


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=3)
    args = parser.parse_args()
    if not 1 <= args.samples <= 20:
        parser.error("samples must be between 1 and 20")
    manifest = ROOT / "crates/cli/Cargo.toml"
    subprocess.run(["cargo", "build", "--locked", "--manifest-path", manifest], check=True)
    cli = manifest.parent / "target/debug/tixology"
    for host in (native, worker):
        with tempfile.TemporaryDirectory(prefix="tix-review-host-") as server:
            with tempfile.TemporaryDirectory(prefix="tix-review-client-") as client, host(server) as origin:
                runs = [exercise(origin, Path(client), cli, sample) for sample in range(args.samples)]
        for index, label in enumerate(("initial_retained_work_409", "verified_resume")):
            values = sorted(row[index] for row in runs)
            p95 = values[math.ceil(0.95 * len(values)) - 1]
            print(f"{host.__name__} {label} n={len(values)} p50={statistics.median(values):.3f} ms "
                  f"p95={p95:.3f} ms", flush=True)
        print(f"{host.__name__} authority/status/read probes during the 1s wait: "
              f"{sorted({row[2] for row in runs})}; writes: 1 initial, 0 waiting or expired, 1 resumed",
              flush=True)


if __name__ == "__main__":
    main()
