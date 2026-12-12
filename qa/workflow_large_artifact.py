"""Test signed workflow artifact attachment transfer on disposable hosts."""
import argparse
from contextlib import ExitStack, closing
import sqlite3
from hashlib import sha256
import json
import os
import subprocess
from time import monotonic, sleep, time
from pathlib import Path
from tempfile import TemporaryDirectory

from rdf_revision_index import latest_schema_version, project_db, schema_version
from run import ROOT, native, worker
from signing import build_signer
from workflow_integration_preview import TARGET, git
from workflow_lifecycle_first_event import BUILD, PROJECT, request
from workflow_merge_recovery import DIGEST, PACKAGE, signed_inspect
from workflow_staged_integration import approve_and_claim, designate, without_reply
from workflow_staged_integration_independence import OTHER_INTEGRATOR
from workflow_staged_working_roles import builder_to_independent_dispatch

HISTORICAL = (
    ("345c141bb8945f35504bfd7faffca33a8fbab0dc", "d1d71d60999df0b7f265e379b054b26c2bbb3e23", "c82e604d497a379e36d9d49d2b2709cb5f161cea"),
    ("c82e604d497a379e36d9d49d2b2709cb5f161cea", "f65fff088930352ced4b3e6a2d2ac43cf5ccdae5", "88c3c35f8ebb7683d8de187892e5a3e19726de42"),
    ("7228f69642e09366bb828d96d509abffc9f4c6f3", "6326ea19eb38834167efa2dc50aef70dbdd37e30", "9fb40f77b8d6fd3547ee559a1c186f4e17fbdeac"),
)


def approve_technical(cli, origin, state, task, review):
    home = state / "review-cli"
    home.mkdir()
    env = {
        "PATH": os.environ["PATH"], "HOME": str(home), "TIXOLOGY_SECRET_KEY": f"{5:064x}",
        "XDG_CONFIG_HOME": str(home / "config"), "XDG_STATE_HOME": str(home / "state"),
    }
    proof = review["review"]
    command = [
        str(cli), "--origin", origin, "--project", PROJECT.rsplit("/", 1)[-1],
        "workflow", "review", task, "technical", "--artifact", proof["sha256"],
        "--ontology-event", proof["ontology_event_id"], "--findings", "Historical fixture",
        "--attempt", "1", "--enrollment-event", review["enrollment_event_id"],
        "--review-grant", review["review_grant_id"], "--lease-generation",
        str(review["lease_generation"]), "--lease-event", review["lease_event_id"],
        "--expected-sequence", str(review["expected_sequence"]),
        "--operation-key", "historical-artifact-review", "--repo", str(ROOT),
    ]
    result = subprocess.run(command, cwd=home, env=env, text=True, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["state"] == BUILD + "ready-to-push"


def exercise(host, options, state, signer, cli, number, base, head, merge_commit):
    started = monotonic()
    raw = git(ROOT, "diff", "--binary", "--full-index", "--no-ext-diff", "--no-textconv",
              "--no-color", "--src-prefix=a/", "--dst-prefix=b/", "--diff-algorithm=myers",
              "--indent-heuristic", "--find-renames=50%", "--no-relative", "-U3", "--inter-hunk-context=0",
              "-O/dev/null", "--submodule=short", "--ignore-submodules=none", base, head, "--")
    assert 64 * 1024 < len(raw) <= 512 * 1024
    chunks = [raw[offset:offset + 16 * 1024] for offset in range(0, len(raw), 16 * 1024)]
    manifest = {"format": "tixologyWorkflowArtifactV1", "bytes": len(raw),
                "sha256": sha256(raw).hexdigest(),
                "chunks": [sha256(chunk).hexdigest() for chunk in chunks]}
    encoded = json.dumps(manifest, separators=(",", ":"), sort_keys=True)
    artifact = {"base": base, "head": head, "sha256": manifest["sha256"],
                "patch": encoded}
    with ExitStack() as hosts:
        origin = hosts.enter_context(host(state, crash_on_exit=True, **options))

        def send(*args, **kwargs):
            return request(origin, signer)(*args, **kwargs)

        def upload(attempt, submit):
            nonlocal origin
            submit["artifact_attachment"] = True
            route = attempt + "/artifact-parts"
            scope = {key: submit[key] for key in ("workflow_digest", "expected_revision",
                                                  "lease_generation", "lease_event_id",
                                                  "start_event_id", "enrollment_grant_id")}
            scope.update({key: artifact[key] for key in ("base", "head", "sha256")})
            scope["manifest"] = manifest
            for index, chunk in enumerate(chunks):
                body = {**scope, "index": index, "data": chunk.hex()}
                if index == 0:
                    send("POST", route, {**body, "data": b"bad".hex()}, actor=3, status=400)
                    wrong = bytes([chunk[0] ^ 1]) + chunk[1:]
                    send("POST", route, {**body, "data": wrong.hex()}, actor=3, status=400)
                    send("POST", route, {**body, "manifest": {**manifest, "bytes": 512 * 1024 + 1}},
                         actor=3, status=400)
                    send("POST", route, {**body, "lease_generation": scope["lease_generation"] + 1},
                         actor=3, status=409)
                    send("POST", route, body, actor=2, status=403)
                    without_reply(origin, signer, route, body, actor=3, confirm_delivery=True)
                    hosts.close()
                    origin = hosts.enter_context(host(state, crash_on_exit=True, **options))
                    send("GET", attempt + "/artifact/" + artifact["sha256"] + "/parts/0",
                         actor=3, status=404)
                    send("POST", attempt + "/events", submit, actor=3, status=409)
                    send("POST", route, {**body, "head": "1" * 40}, actor=3, status=409)
                receipt = send("POST", route, body, actor=3, raw=True)
                assert send("POST", route, body, actor=3, raw=True) == receipt


        def read(workflow, committed, _grant):
            artifact_route = workflow + "/attempts/1/artifact/" + artifact["sha256"]
            assert send("GET", artifact_route, actor=3)["attachment"] == manifest
            send("GET", f"{artifact_route}/parts/{len(chunks)}", actor=3, status=404)
            send("GET", f"{artifact_route}/parts/0", actor=11, status=404)
            pieces = [bytes.fromhex(send("GET", f"{artifact_route}/parts/{index}", actor=3)["data"])
                      for index in range(len(chunks))]
            assert b"".join(pieces) == raw
            assert committed["artifact_event_id"]
            return artifact_route

        routes = []
        review_route, review = builder_to_independent_dispatch(
            send, reviews=True, pause_technical=True, package=PACKAGE, artifact_override=artifact,
            before_submit=upload, after_commit=lambda *args: routes.append(read(*args)),
            rollback_state=state if host is native else None,
        )
        workflow = review_route.removesuffix("/attempts/1/reviews")
        task = workflow.split("/")[-2]
        approve_technical(cli, origin, state, task, review)
        view = send("GET", workflow)
        events = {row["transition"]: row["event_id"] for row in view["receipts"]}
        case = task, workflow, view, events, None
        closer = designate(send, task, "integrator", OTHER_INTEGRATOR, "historical-closer")
        integration = approve_and_claim(send, case, state, artifact_override=artifact,
                                        pr_number=str(number))
        authorization = json.loads(integration["approval"][-1])
        merge = integration["merge"]
    with host(state, **options) as origin:
        send = request(origin, signer)
        assert send("GET", routes[0], actor=3)["attachment"] == manifest
        sleep(max(0, authorization["recorded_at"] // 1_000_000 + 1 - time() + 0.02))
        objects = {"merge_commit": merge_commit, "target_tip": merge_commit}
        proof = signed_inspect(cli, origin, state, ROOT, task, integration["integrator"],
                               authorization["event_id"], artifact, objects, "two-parent", int(time()), pr_number=number)
        assert proof["merge_commit"] == merge_commit and proof["second_parent"] == head
        assert proof["merge_tree"] == git(ROOT, "rev-parse", merge_commit + "^{tree}").decode().strip()
        merge["proof"] = proof
        endpoint = integration["merge_route"]
        raw_receipt = send("POST", endpoint, merge, actor=8, raw=True)
        assert send("POST", endpoint, merge, actor=8, raw=True) == raw_receipt
        receipt = json.loads(raw_receipt)
        closeout = {
            "workflow_digest": DIGEST, "expected_revision": merge["expected_revision"],
            "expected_sequence": receipt["sequence"] + 1, "integration_event_id": receipt["event_id"],
            "merge_commit": merge_commit, "grant_id": closer, "idempotency_key": "close-historical",
            "approval_digest": merge["approval_digest"], "integration_target": TARGET,
            "reviewed_head": head, "lease_event_id": merge["lease_event_id"],
            "lease_generation": merge["lease_generation"],
        }
        terminal = send("POST", workflow + "/attempts/1/closeout", closeout, actor=10)
        assert terminal["state"] == BUILD + "done"
    with closing(sqlite3.connect(project_db(state))) as database:
        assert schema_version(database) == latest_schema_version()
        assert database.execute("PRAGMA foreign_key_check").fetchall() == []
        assert database.execute("SELECT COUNT(*) FROM workflow_working_artifact_attachments").fetchone() == (1,)
        assert database.execute("SELECT COUNT(*) FROM workflow_working_artifact_parts").fetchone() == (len(chunks),)
    print(f"{host.__name__} historical #{number}: {len(raw)} bytes in {len(chunks)} parts,"
          f" signed review and closeout in {monotonic() - started:.2f}s", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--pull", type=int, choices=(34, 35, 40), action="append")
    args = parser.parse_args()
    if not (args.native_bin or args.worker_config):
        parser.error("provide at least one local host")
    signer = (args.signer or build_signer()).resolve()
    hosts = [(native, {"executable": args.native_bin.resolve()})] if args.native_bin else []
    if args.worker_config:
        hosts.append((worker, {"config": args.worker_config.resolve()}))
    with TemporaryDirectory(prefix="w2d-large-artifacts-") as directory:
        for host, options in hosts:
            for number, (base, head, merge_commit) in zip((34, 35, 40), HISTORICAL):
                if args.pull is None or number in args.pull:
                    exercise(host, options, Path(directory) / f"{host.__name__}-{number}",
                             signer, args.cli.resolve(), number, base, head, merge_commit)
