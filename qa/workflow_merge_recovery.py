"""Exercise signed writable merge proofs and durable investigations on disposable hosts."""
import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time, time_ns
from urllib.parse import urlsplit

from rdf_revision_index import project_db
from run import ROOT, native, worker
from signing import build_signer
from workflow_integration_preview import TARGET, fixture_provider, git
from workflow_lifecycle_first_event import BUILD, PROJECT, request
from workflow_staged_integration import approve_and_claim, prepare, without_reply
from workflow_staged_integrator_recovery import CONTROLLER, designate, hold_designation
from workflow_hold_preview import DELEGATOR
from workflow_staged_integration_independence import OTHER_INTEGRATOR
from workflow_staged_working_roles import WorkingRolePackage

DIGEST = "5979638877927382d24c2da8e21839f8d2c88db291f42e36d4f29a571f4dd5ca"
PACKAGE = WorkingRolePackage(
    DIGEST, ROOT / "crates/workflow/packages/predetermined-tree-merge-recovery-preview.ttl",
    "0.6.0-merge-recovery-preview", BUILD + "approve-technical-transition",
)
QUEUE = PROJECT + "/workflow/integration-investigations"


def artifact_fixture(repo):
    repo.mkdir()
    git(repo, "init", "--quiet", "--object-format=sha1", "--initial-branch=main")
    git(repo, "commit", "--quiet", "--allow-empty", "-m", "review base")
    base = git(repo, "rev-parse", "HEAD").decode().strip()
    git(repo, "switch", "--quiet", "-c", "reviewed")
    for name in ("first", "second"):
        (repo / name).write_text(f"reviewed {name}\n")
        git(repo, "add", name)
        git(repo, "commit", "--quiet", "-m", f"reviewed {name}")
    head = git(repo, "rev-parse", "HEAD").decode().strip()
    patch = git(repo, "diff", "--binary", "--full-index", "--no-ext-diff", "--no-textconv",
                "--no-color", "--no-renames", "--src-prefix=a/", "--dst-prefix=b/", base, head, "--")
    git(repo, "switch", "--quiet", "main")
    return {"base": base, "head": head, "patch": patch.decode(), "sha256": sha256(patch).hexdigest()}


def provider_merge(repo, base, method):
    if method != "squash":
        (repo / "unrelated").write_text("target advanced after review\n")
        git(repo, "add", "unrelated")
        git(repo, "commit", "--quiet", "-m", "new target")
    onto = git(repo, "rev-parse", "HEAD").decode().strip()
    if method == "squash":
        git(repo, "merge", "--quiet", "--squash", "reviewed")
        git(repo, "commit", "--quiet", "-m", "squash")
    elif method == "two-parent":
        git(repo, "merge", "--quiet", "--no-ff", "--no-edit", "reviewed")
    else:
        git(repo, "switch", "--quiet", "reviewed")
        git(repo, "rebase", "--quiet", "--onto", onto, base)
        git(repo, "switch", "--quiet", "main")
        git(repo, "merge", "--quiet", "--ff-only", "reviewed")
    merge = git(repo, "rev-parse", "HEAD").decode().strip()
    return {"merge_commit": merge, "target_tip": merge}, onto


def signed_inspect(cli, origin, state, repo, task, grant, auth, artifact, objects, method, observed, *, pr_number=7):
    stub = fixture_provider(state, artifact, objects, merged_at=observed, pr_number=pr_number)
    pull = stub / "pr.json"
    pull.write_text(json.dumps({**json.loads(pull.read_text()), "draft": False}))
    environment = {key: os.environ[key] for key in ("PATH", "TMPDIR") if key in os.environ}
    environment.update({
        "HOME": str(stub), "PATH": str(stub) + os.pathsep + environment["PATH"],
        "XDG_CONFIG_HOME": str(stub / "config"), "XDG_STATE_HOME": str(stub / "state"),
        "TIXOLOGY_SECRET_KEY": f"{8:064x}",
    })
    command = [str(cli.resolve()), "--origin", origin, "--project", PROJECT.rsplit("/", 1)[-1],
               "workflow", "integration", "inspect", task, "--attempt", "1", "--grant", grant,
               "--pr", str(pr_number), "--authorization-event", auth, "--repo", str(repo),
               "--replay-method", method]
    result = subprocess.run(command, cwd=repo, env=environment, text=True, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["status"] == "merged_record_required", payload
    return payload["proof"]


def recover_expired_integrator(send, workflow, integration, merge):
    claim_route, prior, _, prior_raw = integration["claim"]
    old = json.loads(prior_raw)
    sleep(max(0, old["expires_at"] / 1_000_000 - time() + 0.03))
    expiry = {
        **{key: prior[key] for key in ("workflow_digest", "expected_revision")},
        "expected_state": BUILD + "integrating", "expected_sequence": old["sequence"] + 1,
        "lease_generation": old["generation"], "lease_event_id": old["event_id"],
    }
    hold = send("POST", workflow + "/working-role-expiry", expiry)
    assert hold["to_state"] == BUILD + "integrating-hold-unconfirmed"
    scope = {
        **{key: prior[key] for key in ("workflow_digest", "expected_revision",
                                       "authorization_event_id", "approval_digest")},
        "expected_sequence": hold["sequence"] + 1, "hold_event_id": hold["event_id"],
        "lease_generation": hold["generation"], "lease_event_id": hold["lease_event"],
    }
    observation = {
        "scope": scope, "grant_id": integration["maintainer"], "idempotency_key": "pin-rebase-observation",
        "observed_at": time_ns() // 1000,
        "observation": {"kind": "merged", "draft": False, "proof": merge["proof"]},
    }
    observe_route = workflow + "/working-integrator-observation"
    observed = send("POST", observe_route, observation, actor=7)
    assert send("POST", observe_route, observation, actor=7) == observed
    resume_route = workflow + "/working-integrator-resume"
    consent = {
        "scope": scope, "hold_grant_id": "merge-recovery-controller",
        "idempotency_key": "resume-pinned-rebase", "observation_event_id": observed["event_id"],
    }
    send("POST", resume_route, consent, actor=11)
    successor = send("POST", claim_route, {
        **prior, "expected_sequence": hold["sequence"] + 2, "expected_generation": hold["generation"],
        "grant_id": "replacement-merge-worker", "idempotency_key": "replace-expired-integrator",
        "lease_seconds": 60,
    }, actor=9)
    send("POST", integration["merge_route"], merge, actor=8, status=409)
    merge.update(
        lease_event_id=successor["event_id"], lease_generation=successor["generation"],
        expected_sequence=successor["sequence"] + 1, grant_id="replacement-merge-worker",
    )


def exercise(host, options, signer, cli, state, method, authority_loss=False):
    started = monotonic()
    repo = state.with_name(state.name + "-objects")
    artifact = artifact_fixture(repo)
    with host(state, crash_on_exit=True, **options) as origin:
        assert urlsplit(origin).hostname == "127.0.0.1"
        send = request(origin, signer)
        case = prepare(send, package=PACKAGE, artifact_override=artifact)
        task, workflow, view, _, _ = case
        assert view["workflow"]["digest"] == DIGEST
        closer = designate(send, task, "integrator", OTHER_INTEGRATOR, "merge-recovery-closer")
        if method == "rebase":
            designate(send, task, "integrator", DELEGATOR, "replacement-merge-worker")
            hold_designation(send, task, "merge-recovery-controller", CONTROLLER)
        integration = approve_and_claim(send, case, state, artifact_override=artifact,
                                        lease_seconds=8 if method == "rebase" else 300)
        authorization = json.loads(integration["approval"][-1])
        merge = integration["merge"]
        initial = send("GET", workflow)
        assert initial["workflow"]["state"] == BUILD + "integrating"
    objects, onto = provider_merge(repo, artifact["base"], method)
    sleep(max(0, authorization["recorded_at"] // 1_000_000 + 1 - time() + 0.02))
    observed = int(time())
    with host(state, crash_on_exit=True, **options) as origin:
        send = request(origin, signer)
        proof = signed_inspect(cli, origin, state, repo, task, integration["integrator"],
                               authorization["event_id"], artifact, objects, method, observed)
        assert proof["first_parent"] == onto and proof["head"] == artifact["head"]
        assert proof["merge_commit"] == objects["merge_commit"]
        assert (proof["merge_tree"] == proof["reviewed_head_tree"]) == (method == "squash")
        if method == "rebase":
            assert len(proof["replay"]["rewritten_commits"]) == 2
        if method == "two-parent":
            assert proof["second_parent"] == artifact["head"]
        assert send("GET", workflow) == initial
        assert send("GET", QUEUE) == {"investigations": [], "next": None}
        send("GET", QUEUE, actor=8, status=403)
        route = workflow + "/attempts/1/integration-investigations"
        investigation = {
            **{key: merge[key] for key in ("workflow_digest", "expected_revision", "expected_sequence",
                                           "grant_id", "authorization_event_id", "approval_digest")},
            "idempotency_key": "wrong-target", "reason": "wrong_target",
            "evidence_digest": sha256(b"isolated fixture wrong target").hexdigest(),
        }
        send("POST", route, investigation, actor=7, status=403)
        send("POST", route, {**investigation, "expected_sequence": investigation["expected_sequence"] + 1},
             actor=8, status=409)
        send("POST", route, {**investigation, "idempotency_key": integration["claim"][1]["idempotency_key"]},
             actor=8, status=409)
        notice = send("POST", route, investigation, actor=8)
        send("POST", route, {**investigation, "reason": "ambiguous_merge"}, actor=8, status=409)
        assert send("GET", QUEUE)["investigations"] == [{**notice, "status": "open"}]
        assert send("GET", workflow) == initial
        if authority_loss:
            send("POST", PROJECT + f"/grants/{integration['maintainer']}/revoke")
            assert send("GET", QUEUE)["investigations"] == [{**notice, "status": "authority_lost"}]
            assert send("GET", workflow)["workflow"]["state"] == BUILD + "integrating"
            print(f"{host.__name__} revoked authority retained the unresolved investigation", flush=True)
            return


    merge["proof"] = proof
    with host(state, crash_on_exit=True, **options) as origin:
        send = request(origin, signer)
        assert send("POST", route, investigation, actor=8) == notice
        assert send("GET", QUEUE)["investigations"] == [{**notice, "status": "open"}]
        context = integration["merge_route"].removesuffix("/integrations")
        context += f"/integration-context/integrator/{integration['integrator']}"
        assert send("GET", context, actor=8)["investigation"]["status"] == "open"
        endpoint = integration["merge_route"]
        send("POST", endpoint, {**merge, "idempotency_key": investigation["idempotency_key"]}, actor=8, status=409)
        if method == "rebase":
            recover_expired_integrator(send, workflow, integration, merge)
        writer = 9 if method == "rebase" else 8
        send("POST", endpoint, {**merge, "proof": {**proof, "target_ref": "refs/heads/other"}},
             actor=writer, status=409)
        send("POST", endpoint, {**merge, "proof": {**proof, "replay": {
            **proof["replay"], "reviewed_base": "a" * 40,
        }}}, actor=writer, status=400 if method == "squash" else 409)
        bare = {key: val for key, val in proof.items() if key != "replay"}
        send("POST", endpoint, {**merge, "proof": bare}, actor=writer, status=400)
        without_reply(origin, signer, endpoint, merge, actor=writer, confirm_delivery=True)
        assert send("GET", QUEUE)["investigations"] == []
        assert not any(row["id"] == task for row in send("GET", PROJECT + "/tasks/ready"))
    with host(state, **options) as origin:
        send = request(origin, signer)
        raw = send("POST", endpoint, merge, actor=writer, raw=True)
        receipt = json.loads(raw)
        assert send("POST", endpoint, merge, actor=writer, raw=True) == raw
        assert receipt["proof"] == proof
        closeout = {
            "workflow_digest": DIGEST, "expected_revision": merge["expected_revision"],
            "expected_sequence": receipt["sequence"] + 1, "integration_event_id": receipt["event_id"],
            "merge_commit": proof["merge_commit"], "grant_id": closer, "idempotency_key": "close-merge",
            "approval_digest": merge["approval_digest"], "integration_target": TARGET,
            "reviewed_head": proof["head"], "lease_event_id": merge["lease_event_id"],
            "lease_generation": merge["lease_generation"],
        }
        closeout_route = workflow + "/attempts/1/closeout"
        send("POST", closeout_route, {**closeout, "grant_id": integration["integrator"]}, actor=8, status=403)
        terminal = send("POST", closeout_route, closeout, actor=10, raw=True)
        assert send("POST", closeout_route, closeout, actor=10, raw=True) == terminal
        assert json.loads(terminal)["state"] == BUILD + "done"
    with closing(sqlite3.connect(project_db(state))) as db:
        assert db.execute("SELECT status, resolution_event_id FROM workflow_working_integration_investigation_status"
                          " WHERE task_id = ?", (task,)).fetchall() == [("resolved", receipt["event_id"])]
        for table in ("workflow_working_integration_proofs", "workflow_working_closeouts"):
            assert db.execute(f"SELECT COUNT(*) FROM {table} WHERE task_id = ?", (task,)).fetchone() == (1,)
    print(f"{host.__name__} {method} signed recovery and closeout passed in {monotonic() - started:.2f}s", flush=True)


def legacy_upgrade(predecessor, candidate, signer, state):
    with native(state, crash_on_exit=True, executable=predecessor) as origin:
        send = request(origin, signer)
        case = prepare(send)
        _, workflow, _, _, _ = case
        integration = approve_and_claim(send, case, state)
        before = send("GET", workflow)
    merge = integration["merge"]
    route = integration["merge_route"]
    sleep(max(0, integration["approval_at"] // 1_000_000 + 1 - time() + 0.02))
    merge["proof"]["reported_merged_at"] = int(time())
    with native(state, crash_on_exit=True, executable=candidate) as origin:
        send = request(origin, signer)
        assert send("GET", workflow) == before
        proof = merge["proof"]
        incompatible = {
            **proof, "verification": "githubReviewedReplayAttestation",
            "replay": {"method": "squash", "reviewed_base": proof["first_parent"]},
        }
        send("POST", route, {**merge, "proof": incompatible}, actor=8, status=400)
        original = send("POST", route, merge, actor=8, raw=True)
        assert json.loads(original)["proof"] == proof
    with native(state, executable=candidate) as origin:
        assert request(origin, signer)("POST", route, merge, actor=8, raw=True) == original
    print("native predecessor pin upgraded with an exact legacy signed receipt", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--native-predecessor", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--method", choices=("two-parent", "rebase", "squash"), action="append")
    parser.add_argument("--authority-loss", action="store_true")
    args = parser.parse_args()
    if not (args.native_bin or args.worker_config):
        parser.error("provide at least one local host")
    signer = (args.signer or build_signer()).resolve()
    with TemporaryDirectory(prefix="w2d-merge-recovery-") as directory:
        path = Path(directory)
        if args.native_predecessor:
            if not args.native_bin:
                parser.error("--native-predecessor requires --native-bin")
            legacy_upgrade(args.native_predecessor.resolve(), args.native_bin.resolve(), signer, path / "upgrade")
        methods = args.method or (("two-parent",) if args.authority_loss else ("two-parent", "rebase", "squash"))
        for method in methods:
            if args.native_bin:
                exercise(native, {"executable": args.native_bin.resolve()}, signer, args.cli, path / ("native-" + method), method, args.authority_loss)
            if args.worker_config:
                exercise(worker, {"config": args.worker_config.resolve()}, signer, args.cli, path / ("workerd-" + method), method, args.authority_loss)
