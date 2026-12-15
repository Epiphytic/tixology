"""Verify signed scaling admission and evidence on disposable local hosts.

Build both hosts with workflow-role-preview and the phased coordinator qualification
environment used by qa/run.py --suggestion-pool-parity.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
from time import monotonic, sleep
from unittest.mock import patch

from rdf_revision_index import latest_schema_version, project_db
from run import native, worker
from signing import build_signer
from workflow_lifecycle_first_event import request
from workflow_phased_coordinator import claim_request, enroll
from workflow_rework_profile import BUILDER, signed
from workflow_schedule import BRANCH, PHASES, RELEASE, policy, seed
from workflow_staged_integration import check_schema

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"))
import role_standby as standby

SCALING = RELEASE + "/scaling"
STALE = RELEASE.split("/phases/", 1)[0] + "/workflow/stale"
DECISION_KEYS = {"active", "productive", "limit", "admit", "reason", "next"}


def decision(send, body=None):
    result = (
        send("GET", RELEASE).get("scaling")
        if body is None
        else send("POST", SCALING, body)
    )
    assert isinstance(result, dict) and DECISION_KEYS <= result.keys(), ("missing scaling decision", result)
    return result


def scoped_enrollment(send, name, file):
    phase = f"phase-{name}"
    branch = BRANCH + phase + "/"
    send("POST", PHASES, {"id": phase, "path": branch}, status=201)
    send("POST", PHASES + f"/{phase}/accept", {"tasks": []})
    return enroll(send, name, branch, document={
        "scaling_scope": {"files": [file], "regions": [], "interfaces": [], "changes": []},
    })


def ledger(state):
    with closing(sqlite3.connect(project_db(state))) as db:
        events = db.execute(
            """SELECT task_id, kind, digest, recorded_at
                 FROM workflow_schedule_scaling_events WHERE phase_id = 'release'"""
        ).fetchall()
        limits = db.execute(
            """SELECT build_limit FROM workflow_schedule_scaling_decisions
                 WHERE phase_id = 'release' ORDER BY sequence"""
        ).fetchall()
    return events, [limit for (limit,) in limits]


def observe_workspace(send, workspace, window_open):
    workspace.mkdir()
    file = workspace / "src/common.rs"
    file.parent.mkdir()
    file.write_text("preexisting\n")
    plan = {
        "phase": "release",
        "roles": [{"stage": "build", "signer": BUILDER, "workspace": str(workspace)}],
    }
    monitor = standby.ScalingMonitor(plan, workspace)
    posts = []

    def transport(command, method, route, *args, body=None, timeout):
        assert command == "request" and timeout == 10
        assert route == "/phases/release/schedule" + ("/scaling" if method == "POST" else ""), route
        result = send(method, RELEASE + ("/scaling" if method == "POST" else ""), body)
        if method == "POST":
            assert args == ("--json", "-")
            posts.append((body, result))
        else:
            assert method == "GET" and not args and body is None
        return result

    with patch.object(standby, "read", side_effect=transport):
        monitor.tick(0)
        assert len(posts) == 1 and posts[0][0] == {"events": []}, posts
        assert posts[0][1]["active"] == 1 and posts[0][1]["productive"] == 0, posts
        assert posts[0][1]["active_scopes"][0]["id"] == "primary", posts
        (workspace / "unrelated.txt").write_text("out of scope\n")
        monitor.tick(60)
        assert len(posts) == 2 and posts[1][0] == {"events": []}, posts
        file.write_text("in scope change\n")
        sleep(max(0, window_open - monotonic()))
        monitor.tick(120)

    assert len(posts) == 3, posts
    body, expanded = posts[-1]
    (observation,) = body["events"]
    assert observation == {
        "id": "primary", "kind": "diff",
        "digest": standby.scoped_digest(workspace, {"files": ["src/common.rs"]}),
    }, observation
    assert len(observation["digest"]) == 64, observation
    return observation, expanded


def exercise(host, options, state, signer):
    with host(state, **options) as origin:
        send = request(origin, signer)
        seed(send)
        policy(send, parallelism=3, build=3)
        primary = scoped_enrollment(send, "primary", "src/common.rs")
        conflict = scoped_enrollment(send, "conflict", "src/common.rs")
        left = scoped_enrollment(send, "left", "src/independent.rs")
        right = scoped_enrollment(send, "right", "src/independent.rs")
        primary_route, primary_body = claim_request(primary)
        conflict_route, conflict_body = claim_request(conflict)

        send("POST", STALE, {"phase": "release"}, actor=3, status=403)
        assert send("POST", STALE, {"phase": "release"})["assignments"] == []
        send("POST", STALE, {"phase": "release", "thresholds": {"idle": 0}}, status=400)
        send("POST", STALE, {"phase": "missing"}, status=404)
        assert decision(send)["limit"] == 1
        send("POST", SCALING, {}, actor=3, status=403)
        baseline = decision(send, {"window": 1, "ttl": 2, "budget": 2})
        assert baseline["active"] == baseline["productive"] == 0, baseline
        assert baseline["limit"] == 1 and baseline["admit"] == ["primary"], baseline

        receipt = send("POST", primary_route, primary_body, actor=3, raw=True)
        window_open = monotonic() + 1.05
        (unknown,) = send("POST", STALE, {"phase": "release"})["assignments"]
        assert (unknown["id"], unknown["state"], unknown["reason"]) == (
            "primary", "unknown", "worker_visibility_unknown",
        ), unknown
        stale_claim = {**conflict_body, "expected_revision": conflict_body["expected_revision"] + 1}
        send("POST", conflict_route, stale_claim, actor=3, status=409)
        send("POST", conflict_route, conflict_body, actor=3, status=409)
        assert send("POST", primary_route, primary_body, actor=3, raw=True) == receipt

        observation = {"id": "primary", "kind": "test", "digest": "a" * 64}
        send("POST", SCALING, {"events": [
            {**observation, "digest": "b" * 64},
            {**observation, "digest": "bad-digest"},
        ]}, status=400)
        assert decision(send)["productive"] == 0
        send("POST", SCALING, {"events": [{**observation, "kind": "accepted"}]}, status=400)
        observation, expanded = observe_workspace(send, state.with_name(f"{state.name}-workspace"), window_open)
        assert expanded["active"] == expanded["productive"] == 1, expanded
        stale = send("POST", STALE, {"phase": "release"})
        assert stale["protocol"] == "stale-v1", stale
        (progress,) = stale["assignments"]
        assert progress["state"] == "progress" and "digest" not in progress, progress
        assert expanded["limit"] == 2 and len(expanded["admit"]) == 1, expanded
        assert expanded["admit"][0] in {"left", "right"}, expanded
        send("POST", conflict_route, conflict_body, actor=3, status=409)

        barrier = Barrier(2)

        def claim_contender(context):
            route, body = claim_request(context)
            barrier.wait(timeout=5)
            return signed(origin, signer, "POST", route, body, actor=3, expect=(200, 409))

        with ThreadPoolExecutor(max_workers=2) as pool:
            contenders = list(pool.map(claim_contender, (left, right)))
        assert sum("error" not in result for result in contenders) == 1, contenders
        assert send("GET", RELEASE)["occupancy"]["build"] == 2
        expiry_deadline = monotonic() + 6
        observed = decision(send)
        while observed["productive"] > 0 and monotonic() < expiry_deadline:
            sleep(0.05)
            observed = decision(send)
        assert observed["active"] == 2 and observed["productive"] == 0, observed

    events, limits = ledger(state)
    assert len(events) == 1 and events[0][:3] == ("primary", "diff", observation["digest"]), events
    assert limits == [1, 1, 1, 2], limits
    with host(state, **options) as origin:
        send = request(origin, signer)
        assert send("POST", primary_route, primary_body, actor=3, raw=True) == receipt
        persisted = decision(send)
        assert persisted["active"] == 2 and persisted["productive"] == 0, persisted
        replayed = decision(send, {"events": [observation]})
        assert replayed["productive"] == 0 and replayed["admit"] == [], replayed
    replayed_events, replayed_limits = ledger(state)
    assert replayed_events == events, replayed_events
    assert len(replayed_limits) == len(limits) + 1 and replayed_limits[:-1] == limits, replayed_limits
    # Seed an accumulated history with the host stopped. The nearest old
    # observation is just before the lease, even if it shares the same second.
    with closing(sqlite3.connect(project_db(state))) as db, db:
        (start,) = db.execute(
            "SELECT MAX(recorded_at) FROM workflow_working_role_leases WHERE task_id = 'primary'"
        ).fetchone()
        db.executemany(
            """INSERT INTO workflow_schedule_scaling_events
               (phase_id, task_id, kind, digest, recorded_at)
               VALUES ('release', 'primary', 'diff', ?, ?)""",
            ((format(index, "064x"), start - 1) for index in range(4097)),
        )
    with host(state, **options) as origin:
        result = request(origin, signer)("POST", STALE, {"phase": "release"})
        progress = next(row for row in result["assignments"] if row["id"] == "primary")
        assert progress["last_progress_at"] == events[0][3] // 1_000_000, progress

    with closing(sqlite3.connect(project_db(state))) as db, db:
        db.execute(
            "UPDATE workflow_schedule_scaling_events SET recorded_at = ? WHERE recorded_at = ?",
            (start, start - 1),
        )
    with host(state, **options) as origin:
        request(origin, signer)("POST", STALE, {"phase": "release"}, status=413)
    return tuple(tuple(result[key] for key in ("active", "productive", "limit"))
                 for result in (baseline, expanded, replayed))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    args = parser.parse_args()
    hosts = []
    if args.native_bin:
        hosts.append((native, {"executable": args.native_bin.resolve(strict=True)}))
    if args.worker_config:
        hosts.append((worker, {"config": args.worker_config.resolve(strict=True)}))
    if not hosts:
        parser.error("select at least one host with --native-bin or --worker-config")
    signer = args.signer or build_signer()
    results = []
    with TemporaryDirectory(prefix="phase-scaling-") as directory:
        root = Path(directory)
        with patch.dict(os.environ, {
            "XDG_CONFIG_HOME": directory, "XDG_STATE_HOME": directory,
            "CLOUDFLARE_CF_FETCH_ENABLED": "false", "CLOUDFLARE_DEV_REGISTRY_PATH": str(root / "registry"),
        }):
            for host, options in hosts:
                started = monotonic()
                state = root / host.__name__
                results.append(exercise(host, options, state, signer))
                check_schema(state, latest_schema_version())
                print(f"{host.__name__}: signed scaling scenario passed in {monotonic() - started:.2f}s",
                      flush=True)
    assert all(result == results[0] for result in results), results


if __name__ == "__main__":
    main()
