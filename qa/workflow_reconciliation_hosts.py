"""Replay staged merge reconciliation on signed disposable local hosts."""
import argparse
from contextlib import ExitStack, closing
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time
from urllib.parse import urlsplit

from rdf_revision_index import latest_schema_version, project_db
from run import native, worker
from signing import build_signer
from workflow_lifecycle_first_event import BRANCH, BUILD, PROJECT, request
from workflow_staged_integration import approve_and_claim, check_schema, prepare, without_reply
from workflow_staged_integration_independence import OTHER_INTEGRATOR
from workflow_staged_integrator_recovery import designate
from workflow_integration_preview import TARGET, fixture_provider, git
from workflow_covered_by_preview import REQUIREMENTS, completion_watch, exercise as exercise_coverage
from test_workflow_reconciliation import reconcile

def reviewed_artifact(repo, number):
    if not repo.exists():
        repo.mkdir()
        git(repo, "init", "--quiet", "--object-format=sha1", "--initial-branch=main")
        git(repo, "commit", "--quiet", "--allow-empty", "-m", "initial target")
    base = git(repo, "rev-parse", "HEAD").decode().strip()
    git(repo, "switch", "--quiet", "-c", f"reviewed-{number}")
    (repo / str(number)).write_text(f"Reviewed requirement for {number}\n")
    git(repo, "add", str(number))
    git(repo, "commit", "--quiet", "-m", f"reviewed {number}")
    head = git(repo, "rev-parse", "HEAD").decode().strip()
    patch = git(repo, "diff", "--binary", "--full-index", "--no-ext-diff", "--no-textconv",
                "--no-renames", "--no-color", "--src-prefix=a/", "--dst-prefix=b/", base, head, "--")
    git(repo, "switch", "--quiet", "main")
    return {"base": base, "head": head, "patch": patch.decode(), "sha256": sha256(patch).hexdigest()}


def merge_offline(repo, number, artifact):
    git(repo, "merge", "--quiet", "--squash", f"reviewed-{number}")
    git(repo, "commit", "--quiet", "-m", f"provider merge {number}")
    merge = git(repo, "rev-parse", "HEAD").decode().strip()
    tree = git(repo, "rev-parse", "HEAD^{tree}").decode().strip()
    assert git(repo, "rev-list", "--parents", "-n", "1", merge).decode().split() == [merge, artifact["base"]]
    assert git(repo, "rev-parse", artifact["head"] + "^{tree}").decode().strip() == tree
    return {"merge_commit": merge, "target_tip": merge, "merge_tree": tree, "reviewed_head_tree": tree}


def inspect_cli(cli, origin, state, task, repo, number, authorization, integrator, artifact, proof):
    fixture = fixture_provider(state, artifact, proof, merged_at=proof["reported_merged_at"])
    launch = fixture / "gh"
    launch.write_text(launch.read_text().replace("/pulls/7)", f"/pulls/{number})"))
    pr = fixture / "pr.json"
    pr.write_text(json.dumps({**json.loads(pr.read_text()), "draft": False, "number": number}))
    environment = {key: os.environ[key] for key in ("PATH", "TMPDIR") if key in os.environ}
    environment.update({
        "HOME": str(fixture), "PATH": str(fixture) + os.pathsep + environment["PATH"],
        "XDG_CONFIG_HOME": str(fixture / "config"), "XDG_STATE_HOME": str(fixture / "state"),
        "TIXOLOGY_SECRET_KEY": f"{8:064x}",
    })
    command = [str(cli.resolve()), "--origin", origin, "--project", PROJECT.rsplit("/", 1)[-1],
               "workflow", "integration", "inspect", task, "--attempt", "1", "--grant", integrator,
               "--pr", str(number), "--authorization-event", authorization["event_id"], "--repo", str(repo)]
    completed = subprocess.run(command, cwd=repo, env=environment, text=True, capture_output=True, timeout=30)
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    assert report["status"] == "merged_record_required", report
    assert report["merge_commit"] == proof["merge_commit"]
    assert report["verification"]["merged_tree"] == proof["merge_tree"]


def exercise_merge(host, options, signer, state, repo, number, cli):
    started = monotonic()
    artifact = reviewed_artifact(repo, number)
    with ExitStack() as stack:
        origin = stack.enter_context(host(state, crash_on_exit=True, **options))
        assert urlsplit(origin).hostname == "127.0.0.1"

        def send(*parts, **kwargs):
            return request(origin, signer)(*parts, **kwargs)

        def after_commit(workflow, committed, grant):
            nonlocal origin
            stack.close()
            origin = stack.enter_context(host(state, crash_on_exit=True, **options))
            view = send("GET", workflow)
            assert view["workflow"]["state"] == BUILD + "committed"
            assert view["receipts"][-1]["event_id"] == committed["event_id"]
            task = workflow.split("/")[-2]
            assert not any(row["id"] == task for row in send("GET", PROJECT + "/tasks/ready"))
            send("POST", PROJECT + "/tasks/" + task + "/claim", {"lease_seconds": 30}, actor=3, status=409)
            send("POST", workflow + "/leases", {
                "idempotency_key": "unexpected-second-build", "workflow_digest": view["workflow"]["digest"],
                "attempt": 1, "role": BUILD + "builder", "expected_state": BUILD + "ready",
                "expected_revision": view["work_revision"], "expected_sequence": committed["sequence"] + 1,
                "expected_generation": 1, "lease_seconds": 60, "enrollment_grant_id": grant,
            }, actor=3, status=409)

        case = prepare(send, artifact_override=artifact, after_commit=after_commit)
        task, workflow, _, _, _ = case
        closer = designate(send, task, "integrator", OTHER_INTEGRATOR, "reconciliation-closer")
        integration = approve_and_claim(send, case, state, artifact_override=artifact, pr_number=str(number))
        assert not any(row["id"] == task for row in send("GET", PROJECT + "/tasks/ready"))
        view = send("GET", workflow)
        assert view["workflow"]["state"] == BUILD + "integrating"

    # Simulate a provider merge while the project host and integration worker are down.
    merge = integration["merge"]
    route = integration["merge_route"]
    proof = merge["proof"]
    authorization = json.loads(integration["approval"][-1])
    sleep(max(0, authorization["recorded_at"] // 1_000_000 + 1 - time() + 0.02))
    proof.update(merge_offline(repo, number, artifact), reported_merged_at=int(time()))
    with host(state, crash_on_exit=True, **options) as origin:
        send = request(origin, signer)
        assert send("GET", workflow) == view
        if cli is not None:
            inspect_cli(cli, origin, state, task, repo, number, authorization,
                        integration["integrator"], artifact, proof)
        row = view["receipts"][-1]
        inventory = [{
            "task": task, "revision": view["work_revision"], "workflow_digest": view["workflow"]["digest"],
            "state": view["workflow"]["state"], "sequence": row["sequence"], "required_event": row["event_id"],
        }]
        ledger = state.parent / f"{host.__name__}-preview-{number}.sqlite3"

        def read(name):
            return send("GET", PROJECT + "/tasks/" + name + "/workflow", actor=8)

        preview = reconcile.scan(ledger, origin, PROJECT, f"fixture-{number}", inventory, 1, read)
        assert preview["observations"][0]["status"] == "preview_match", preview
        assert reconcile.scan(ledger, origin, PROJECT, f"fixture-{number}", inventory, 1, read)["changed"] == 0
        assert send("GET", workflow) == view
        send("POST", route, {**merge, "proof": {**proof, "merge_parent_count": 2,
                                                "second_parent": proof["head"]}}, actor=8, status=400)
        send("POST", route, {**merge, "proof": {**proof, "target_ref": "refs/heads/other"}},
             actor=8, status=409)
        send("POST", route, {**merge, "expected_revision": merge["expected_revision"] + 1},
             actor=8, status=409)
        assert send("GET", workflow) == view
        without_reply(origin, signer, route, merge, confirm_delivery=True)
        assert send("GET", workflow)["workflow"]["state"] == BUILD + "closeout-ready"
    with host(state, crash_on_exit=True, **options) as origin:
        send = request(origin, signer)
        raw = send("POST", route, merge, actor=8, raw=True)
        assert send("POST", route, merge, actor=8, raw=True) == raw
        applied = json.loads(raw)
        assert applied["proof"] == proof
        closeout = {
            "workflow_digest": merge["workflow_digest"],
            "expected_revision": merge["expected_revision"],
            "expected_sequence": applied["sequence"] + 1,
            "integration_event_id": applied["event_id"],
            "merge_commit": proof["merge_commit"],
            "grant_id": closer, "idempotency_key": "close-reconciled-merge",
            "approval_digest": merge["approval_digest"], "integration_target": TARGET,
            "reviewed_head": proof["head"], "lease_event_id": merge["lease_event_id"],
            "lease_generation": merge["lease_generation"],
        }
        closeout_route = workflow + "/attempts/1/closeout"
        with completion_watch(origin, signer, project=PROJECT, branch=BRANCH) as next_completion:
            without_reply(origin, signer, closeout_route, closeout, actor=10, confirm_delivery=True)
            completed = next_completion()
            assert completed["id"] == task and completed["status"] == "completed"
    with host(state, **options) as origin:
        send = request(origin, signer)
        result = send("POST", closeout_route, closeout, actor=10)
        assert result["integration_event_id"] == applied["event_id"]
        assert send("GET", workflow)["workflow"]["state"] == BUILD + "done"
        assert not any(row["id"] == task for row in send("GET", PROJECT + "/tasks/ready"))
    check_schema(state, latest_schema_version())
    with closing(sqlite3.connect(project_db(state))) as db:
        for table in ("workflow_working_integration_proofs", "workflow_working_closeouts"):
            assert db.execute(f"SELECT COUNT(*) FROM {table} WHERE task_id = ?", (task,)).fetchone() == (1,)
        assert db.execute("""
            SELECT COUNT(*) FROM workflow_working_role_leases WHERE task_id = ? AND role = ?
        """, (task, BUILD + "builder")).fetchone() == (1,)
    print(f"{host.__name__} #{number} signed analogue closed in {monotonic() - started:.2f}s", flush=True)
    return proof["merge_commit"]


def exercise(host, options, signer, root, cli):
    repo = root / (host.__name__ + "-git")
    prior = exercise_merge(host, options, signer, root / (host.__name__ + "-34"), repo, 34, cli)
    result = exercise_merge(host, options, signer, root / (host.__name__ + "-35"), repo, 35, cli)
    assert git(repo, "rev-parse", result + "^").decode().strip() == prior
    exercise_coverage(host, options, signer, REQUIREMENTS)
    print(f"{host.__name__} #40 signed covered-by analogue completed", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    parser.add_argument("--cli", type=Path)
    args = parser.parse_args()
    if not (args.native_bin or args.worker_config):
        parser.error("provide at least one local test host")
    signer = args.signer or build_signer()
    with TemporaryDirectory(prefix="w2d-reconciliation-") as directory:
        root = Path(directory)
        if args.native_bin:
            exercise(native, {"executable": args.native_bin}, signer, root, args.cli)
        if args.worker_config:
            exercise(worker, {"config": args.worker_config}, signer, root, args.cli)
