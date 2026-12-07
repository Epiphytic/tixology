"""Qualify signed closeout and ordinary dependency readiness on local hosts."""

import argparse
import json
import math
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns, sleep, time

from run import native, worker
from workflow_build_dispatch_preview import actor_race
from workflow_hold_preview import DELEGATOR, cli_hold as workflow_cli
from workflow_integration_preview import INTEGRATOR, MAINTAINER, TARGET, designate
from workflow_rework_profile import BRANCH, BUILD, PROJECT, bootstrap, signed
from workflow_squash_integration_preview import VERIFICATION, approved_attempt, squash_fixture


def prepare_closeout(send, task, downstream, digest, artifact, objects, *, client=None, previous=False):
    route, revision, events = approved_attempt(send, task, digest, artifact, client=client)
    maintainer = designate(send, task, "maintainer", MAINTAINER)
    integrator = designate(send, task, "integrator", INTEGRATOR)
    standby = "standby-" + task
    send("POST", PROJECT + "/grants", {"id": standby, "parent_id": "root-task",
         "recipient": DELEGATOR, "branch": BRANCH + task + "/", "actions": ["read", "approve"],
         "delegable": False}, expect=201)
    send("POST", PROJECT + "/workflow/integration-authority", {
        "task": task, "grant": standby, "kind": "integrator"})
    send("POST", PROJECT + "/nodes", {"id": downstream, "path": BRANCH + downstream + "/",
         "title": "Waiting for verified closeout"}, expect=201)
    send("POST", PROJECT + "/edges", {
        "from_id": downstream, "to_id": task, "kind": "depends_on"}, expect=201)
    assert downstream not in {node["id"] for node in send("GET", PROJECT + "/tasks/ready")}

    pull = {"id": "9007199254740995", "number": "7",
            "base_repository_id": TARGET["repository_id"], "head_repository_id": TARGET["repository_id"],
            "target_ref": TARGET["ref"], "base": artifact["base"], "head": artifact["head"], "state": "open"}
    auth = send("POST", route + "/integration-authorizations", {
        "workflow_digest": digest, "expected_revision": revision, "grant_id": maintainer,
        "idempotency_key": "authorize", "artifact_event_id": events[0],
        "ontology_event_id": events[1], "technical_event_id": events[2], "pull_request": pull}, actor=7)
    lease = send("POST", route + "/integration-leases", {
        "workflow_digest": digest, "expected_revision": revision, "grant_id": integrator,
        "authorization_event_id": auth["event_id"], "lease_seconds": 60,
        "expected_generation": 0, "idempotency_key": "claim"}, actor=8)
    closeout = {"workflow_digest": digest, "expected_revision": revision, "grant_id": standby,
                "integration_event_id": "unverified", "merge_commit": objects["merge_commit"],
                "idempotency_key": "too-early"}
    send("POST", route + "/closeout", closeout, actor=9, expect=404 if previous else 409)
    merged_at = auth["recorded_at"] // 1_000_000 + 1
    sleep(max(0, merged_at - time() + 0.02))
    proof = {**objects, "pull_request_id": pull["id"], "pull_request_number": pull["number"],
             "base_repository_id": pull["base_repository_id"], "head_repository_id": pull["head_repository_id"],
             "target_ref": pull["target_ref"], "head": pull["head"], "verification": VERIFICATION,
             "reported_merged_at": merged_at}
    record = {"workflow_digest": digest, "expected_revision": revision, "grant_id": integrator,
              "authorization_event_id": auth["event_id"], "lease_generation": lease["generation"],
              "idempotency_key": "integrated", "proof": proof}
    integrated = send("POST", route + "/integrations", record, actor=8)
    assert integrated["to_state"] == BUILD + "closeout-ready"
    assert downstream not in {node["id"] for node in send("GET", PROJECT + "/tasks/ready")}
    closeout["integration_event_id"] = integrated["event_id"]
    return route, revision, record, integrated, closeout, integrator, standby


def exercise(host, options, signer, digest, cli=None, previous=None):
    with TemporaryDirectory(prefix="workflow-proof-closeout-") as state:
        task = "reviewed-for-closeout"
        downstream = "waiting-for-closeout"
        with host(state, crash_on_exit=True, **(previous or options)) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=digest, phase=False)
            repo = Path(state) / "local-objects"
            artifact, objects = squash_fixture(repo)
            client = (cli, origin, repo) if cli else None
            route, revision, record, integrated, closeout, integrator, standby = prepare_closeout(
                send, task, downstream, digest, artifact, objects, client=client, previous=previous)
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            endpoint = route + "/closeout"
            if previous:
                assert send("POST", route + "/integrations", record, actor=8) == integrated
                assert send("GET", route.rsplit("/attempts/", 1)[0])["workflow"]["state"] == BUILD + "closeout-ready"
                assert send("GET", PROJECT + f"/tasks/{task}/status")["status"] == "open"
                assert downstream not in {node["id"] for node in send("GET", PROJECT + "/tasks/ready")}
                send("POST", endpoint, closeout, actor=9, expect=409)
                print("Schema 33 integration receipt replays exactly on schema 34 and its .8 pin stays open")
                return

            send("POST", endpoint, {**closeout, "merge_commit": "f" * 40, "idempotency_key": "wrong-merge"},
                 actor=9, expect=409)
            send("POST", endpoint, {**closeout, "grant_id": "root-task"}, expect=403)

            def contend(key):
                actor, grant = (8, integrator) if key == "first-delivery" else (9, standby)
                return send("POST", endpoint, {**closeout, "grant_id": grant, "idempotency_key": key},
                            actor=actor, expect=(200, 409))

            if cli:
                args = ("integration", "closeout", task, "--attempt", "1", "--grant", standby,
                        "--operation-key", "actual-cli-closeout", "--work-revision", str(revision),
                        "--integration-event", integrated["event_id"], "--merge-commit", objects["merge_commit"])
                closed = workflow_cli(cli, origin, repo, 9, *args)
            else:
                key, closed = actor_race(contend)
                actor, grant = (8, integrator) if key == "first-delivery" else (9, standby)
            assert closed["to_state"] == BUILD + "done"
            assert closed["integration_event_id"] == integrated["event_id"]
            assert sum(node["id"] == downstream for node in send("GET", PROJECT + "/tasks/ready")) == 1
        with host(state, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            if cli:
                assert workflow_cli(cli, origin, repo, 9, *args) == closed
            else:
                assert send("POST", endpoint, {**closeout, "grant_id": grant, "idempotency_key": key}, actor=actor) == closed
            assert send("POST", route + "/integrations", record, actor=8) == integrated
            assert send("GET", route.rsplit("/attempts/", 1)[0])["workflow"]["state"] == BUILD + "done"
            assert send("GET", PROJECT + f"/tasks/{task}/status")["status"] == "completed"
            retained = send("GET", PROJECT + f"/tasks/{task}/revision/{revision}")["completion"]
            assert retained["closeout_event_id"] == closed["event_id"]
            assert "generation" not in retained
            assert sum(node["id"] == downstream for node in send("GET", PROJECT + "/tasks/ready")) == 1
    if cli:
        print("Real CLI replayed the independent standby closeout after both host deaths")
    else:
        print("Signed terminal closeout had one winner, survived both host deaths, and released one direct dependent")


def profile(host, options, signer, digest, tasks):
    elapsed = []
    with TemporaryDirectory(prefix="workflow-closeout-profile-") as state, host(state, **options) as origin:
        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        bootstrap(send, digest=digest, phase=False)
        artifact, objects = squash_fixture(Path(state) / "local-objects", padding=32_000)
        assert 32_000 < len(artifact["patch"].encode()) <= 32 * 1024
        for index in range(tasks):
            task, downstream = f"closeout-{index:03}", f"waiting-{index:03}"
            route, revision, _, integrated, closeout, _, _ = prepare_closeout(
                send, task, downstream, digest, artifact, objects)
            request = {**closeout, "idempotency_key": "profile-closeout"}
            start = perf_counter_ns()
            receipt = send("POST", route + "/closeout", request, actor=9)
            elapsed.append((perf_counter_ns() - start) / 1_000_000)
            assert receipt["to_state"] == BUILD + "done" and receipt["integration_event_id"] == integrated["event_id"]
            assert sum(node["id"] == downstream for node in send("GET", PROJECT + "/tasks/ready")) == 1
            assert send("GET", PROJECT + f"/tasks/{task}/revision/{revision}")["completion"]["closeout_event_id"] == receipt["event_id"]
    print(json.dumps({"tasks": tasks, "timed_signed_closeouts": len(elapsed),
                      "prior_git_patch_bytes": len(artifact["patch"].encode()),
                      "p95_ms": sorted(elapsed)[math.ceil(len(elapsed) * .95) - 1]}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("host", choices=("native", "worker"))
    parser.add_argument("signer", type=Path)
    parser.add_argument("host_config", type=Path)
    parser.add_argument("digest")
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--previous-config", type=Path)
    parser.add_argument("--profile", type=int, metavar="TASKS")
    args = parser.parse_args()
    if args.profile is not None and not 1 <= args.profile <= 32:
        parser.error("--profile requires 1 to 32 tasks")
    cfg = args.host_config.resolve()
    choices = {"native": (native, {"executable": cfg}), "worker": (worker, {"config": cfg})}
    host, options = choices[args.host]
    signer = args.signer.resolve()
    if args.profile is not None:
        profile(host, options, signer, args.digest, args.profile)
        raise SystemExit
    exercise(host, options, signer, args.digest)
    if args.cli:
        exercise(host, options, signer, args.digest, cli=args.cli.resolve())
    if args.previous_config:
        revision33_digest = "c39a11fa3581ee1a93632ad50cbc672e35ff1894e6820a61b28db325765d4e32"
        (option,) = options
        exercise(host, options, signer, revision33_digest, previous={option: args.previous_config.resolve()})
