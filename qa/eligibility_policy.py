"""Check signed project eligibility vocabulary and task authoring on local hosts."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "crates/native/scripts"))

from signing import OPERATOR, SECRET, build_signer
from slot2_exact_claim import BUILDER, signed


def exercise(origin, signer, cli, directory):
    def send(method, route, body=None, *, project="eligibility", expect=200, **kwargs):
        return signed(origin, signer, method, f"/projects/{project}" + route, body,
                      expect=expect, **kwargs)

    def create(id, requirements, *, project="eligibility", expect=201):
        return send("POST", "/nodes", {"id": id, "title": "Author fixture",
                    "path": f"/task/{id}/", "document": {"execution_requirements": requirements}},
                    project=project, expect=expect)

    route = "/eligibility-policy"
    for project in ("eligibility", "other-eligibility"):
        send("POST", "/bootstrap", {"recipient": OPERATOR}, project=project, expect=201)
    standard = send("GET", route)
    assert standard["revision"] == 0
    assert set(standard["fields"]) == {"llm", "harness", "sandbox", "network", "host.os", "host.arch"}
    send("GET", route, actor=2, expect=403)
    create("old-task", {"legacy.field": "old-value"})
    create("old-renderer", {"project.renderer": "old-value"})
    field = {"type": "label", "matching": "any", "mode": "preference",
             "allowed_values": ["metal", "cpu"]}
    policy = {"version": 1, "expected_revision": 0, "fields": {"project.renderer": field}}
    send("POST", "/grants", {"id": "reader", "parent_id": "root-task", "recipient": BUILDER,
                            "branch": "/task/old-task/", "actions": ["read"]}, expect=201)
    send("PUT", route, policy, actor=2, expect=403)
    configured = send("PUT", route, policy)
    assert configured["revision"] == 1
    assert configured["fields"]["project.renderer"] == field | {"allowed_values": ["cpu", "metal"]}
    assert send("GET", route, actor=2) == configured
    assert send("PUT", route, policy, expect=409)["current_revision"] == 1
    send("PUT", route, policy | {"expected_revision": 1, "fields": {
        "project.renderer": field | {"mode": "mandatory", "allowed_values": []}}}, expect=400)
    assert send("GET", route) == configured
    check = route + "/validate"
    assert send("POST", check, {"kind": "capabilities", "labels": {"project.renderer": "cpu"}},
                actor=2)["revision"] == 1
    send("POST", check, {"kind": "requirements", "labels": {"project.renderer": "other"}}, expect=400)
    send("POST", check, {"kind": "capabilities", "labels": {}}, actor=3, expect=403)
    assert send("GET", route, project="other-eligibility") == standard
    create("isolated", {"project.renderer": "old-value"}, project="other-eligibility")

    graph = send("GET", route + "/rdf", actor=2)
    assert graph["revision"] == configured["revision"]
    assert graph == send("GET", route + "/rdf")
    assert '"project.renderer"' in graph["turtle"] and '"metal"' in graph["turtle"]
    assert '"project.renderer"' not in send("GET", route + "/rdf", project="other-eligibility")["turtle"]
    create("known", {"project.renderer": ["cpu", "metal"]})
    create("unknown-value", {"project.renderer": "older"}, expect=400)
    create("unknown-key", {"project.other": "cpu"}, expect=400)
    create("standard", {"llm": "fixture-new-model"})
    assert send("PUT", "/nodes/old-renderer", {"expected_version": 1, "document": {
        "description": "Legacy value retained", "execution_requirements": {"project.renderer": "old-value"}
    }})["document"]["execution_requirements"] == {"project.renderer": "old-value"}
    for capture_route in ("/tasks/add/preview", "/tasks/add"):
        send("POST", capture_route, {"parent": "known", "title": "Fixture capture",
                                    "execution_requirements": {"project.renderer": "older"}}, expect=400)
    send("POST", "/proposals", {"kind": "ticket_edit", "target_id": "known", "expected_version": 1,
                              "ticket_fields": {"execution_requirements": {"project.renderer": "older"}}},
         expect=400)
    plan = {"version": 1, "operation_key": "plan", "phase": {"id": "plan", "path": "/task/plan/"},
            "tasks": [{"local_id": "child", "title": "Fixture planned task", "document": {
                "execution_requirements": {"project.renderer": "metal"}}}]}
    prior = send("POST", "/phases/plan/preview", plan)
    assert prior["eligibility_policy_revision"] == 1
    send("PUT", route, policy | {"expected_revision": 1})
    send("POST", "/phases/plan", plan | {"expected_digest": prior["digest"]}, expect=409)
    prior = send("POST", "/phases/plan/preview", plan)
    send("PUT", route, policy | {"expected_revision": 2, "fields": {
        "project.renderer": field | {"allowed_values": ["cpu"]}}})
    send("POST", "/phases/plan", plan | {"expected_digest": prior["digest"]}, expect=422)

    if cli:
        env = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
        env.update(TIXOLOGY_SECRET_KEY=SECRET, XDG_CONFIG_HOME=str(directory / "config"),
                   XDG_STATE_HOME=str(directory / "state"))
        result = subprocess.run([cli, "--origin", origin, "--project", "eligibility", "eligibility-policy"],
                                cwd=directory, env=env, check=True, capture_output=True, text=True, timeout=10)
        assert json.loads(result.stdout) == send("GET", route)

    start = perf_counter()
    for _ in range(20):
        assert send("POST", check, {"kind": "capabilities", "labels": {
            "project.renderer": "cpu", "llm": "fixture-model"}})["revision"] == 3
    print(f"20 validations of a two-label map against seven definitions in "
          f"{1000 * (perf_counter() - start):.1f} ms")

    fields = {f"custom.key-{key:02}": field | {
        "allowed_values": [f"fixture-{value:02}" for value in range(16)]} for key in range(26)}
    send("PUT", route, policy | {"expected_revision": 3, "fields": fields | {"over-limit": field}},
         expect=400)
    send("PUT", route, policy | {"expected_revision": 3, "fields": fields})
    start = perf_counter()
    for _ in range(20):
        result = send("GET", route + "/rdf")
        assert result["revision"] == 4
    print(f"20 RDF reads of 32 definitions with 416 allowed values in {1000 * (perf_counter() - start):.1f} ms")


def environment_isolation(origin, signer):
    from manifest_registry import public

    def send(method, route, body=None, *, expect=200, actor=1):
        return signed(origin, signer, method, "/projects/env-isolation" + route, body,
                      expect=expect, actor=actor)

    def task(id, minimum, expect):
        send("POST", "/nodes", {"id": id, "title": id, "path": f"/task/{id}/",
             "document": {"execution_requirements": {"environment.isolation": minimum}}}, expect=expect)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    task("missing-policy", "worktree", 400)
    policy = {"version": 1, "expected_revision": 0, "fields": {"environment.isolation": {
        "type": "label", "matching": "any", "mode": "mandatory",
        "allowed_values": ["process", "worktree", "container", "vm"],
    }}}
    send("PUT", "/eligibility-policy", policy)
    task("alternatives", ["process", "vm"], 400)
    task("unknown", "bare-metal", 400)
    task("protected", "container", 201)
    send("POST", "/tasks/protected/claim", {"lease_seconds": 60, "worker_selection": {
        "version": 1, "ignore_preferences": True, "capabilities": {"environment.isolation": "vm"},
    }}, expect=409)

    for actor in (2, 3, 4):
        send("POST", "/grants", {"id": f"actor-{actor}", "parent_id": "root-task",
             "recipient": public(signer, actor), "branch": "/task/",
             "actions": ["read", "claim"]}, expect=201)
    for actor, level in ((3, "worktree"), (4, "vm")):
        send("PUT", "/eligibility-policy/sessions/" + public(signer, actor), {
            "worker": public(signer, 2), "branch": "/task/protected/", "policy_revision": 1,
            "capabilities": {"environment.isolation": level}, "ttl_seconds": 60,
        })
    send("POST", "/tasks/protected/claim", {"lease_seconds": 30}, actor=3, expect=409)
    send("POST", "/tasks/protected/claim", {"lease_seconds": 30}, actor=4)
    field = policy["fields"]["environment.isolation"]
    send("PUT", "/eligibility-policy", policy | {"expected_revision": 1, "fields": {
        "environment.isolation": field | {"allowed_values": ["vm"]},
    }}, expect=409)
    send("PUT", "/eligibility-policy", policy | {"expected_revision": 1, "fields": {}}, expect=409)


def main():
    from run import native, suite_worker

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, choices=("sqlite", "workerd"))
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--cli", type=Path)
    args = parser.parse_args()
    host = native if args.host == "sqlite" else suite_worker()
    options = {"executable": args.native_bin} if args.host == "sqlite" else {"config": args.worker_config}
    signer = build_signer()
    with TemporaryDirectory(prefix="eligibility-policy-") as state:
        with host(state, **options) as origin:
            exercise(origin, signer, args.cli.resolve() if args.cli else None, Path(state))
            environment_isolation(origin, signer)


if __name__ == "__main__":
    main()
