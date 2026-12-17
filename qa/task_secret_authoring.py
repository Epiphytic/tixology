"""Verify task authoring policy on SQLite and local workerd."""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "crates/native/scripts"))

from signing import OPERATOR, SECRET, build_signer
from slot2_exact_claim import BUILDER, signed


def exercise(origin, signer, cli, directory):
    def send(method, route, body=None, *, expect=200, **kwargs):
        return signed(origin, signer, method, "/projects/secret-authoring" + route,
                      body, expect=expect, **kwargs)

    policy_route = "/secrets/authoring-policy"
    preview = "/secrets/authoring-preview"
    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    assert send("GET", policy_route)["revision"] == 0
    catalog = {"compile": "Compile fixture", "publish": "Publish fixture"}
    policy = {"expected_revision": 0, "enabled": True, "references": catalog,
              "defaults": {"/task/build/": ["compile"]}}
    assert send("PUT", policy_route, policy)["revision"] == 1
    send("PUT", policy_route, policy, expect=409)
    send("PUT", policy_route, policy | {"expected_revision": 1}, actor=2, expect=403)
    send("PUT", policy_route, policy | {"expected_revision": 1, "recipe": "fixture"}, expect=400)
    send("GET", policy_route, actor=2, expect=403)

    def entry(name):
        return {"reference": name, "purpose": catalog[name]}

    def effective(explicit, names):
        return {"explicit": explicit, "effective": [entry(name) for name in names]}

    def create(id, path, document=None, expect=201):
        return send("POST", "/nodes", {"id": id, "path": path, "title": id, "document": document},
                    expect=expect)

    send("POST", preview, {"path": "/task/build/", "document": {"secret_references": {
        "explicit": ["unknown"]}}}, expect=400)
    assert create("different", "/task/build-other/")["document"] is None
    inherited = create("inherited", "/task/build/inherited/")
    assert inherited["document"]["secret_references"] == effective([], ["compile"])
    forged = {"secret_references": effective([], ["publish"])}
    create("forged", "/task/build/forged/", forged, expect=400)
    malformed = {"secret_references": {"explicit": ["compile"], "value": "FIXTURE-MARKER"}}
    create("malformed", "/task/build/malformed/", malformed, expect=400)

    path = "/task/build/mixed/"
    draft = {"secret_references": {"explicit": ["publish", "compile", "publish"]}}
    mixed = effective(["compile", "publish"], ["compile", "publish"])
    requirements = {"harness": ["claude", "codex"], "host.os": "macos"}
    assert send("POST", preview, {"path": path, "document": draft})["secret_references"] == mixed
    send("GET", "/nodes/mixed", expect=404)
    assert create("mixed", path, draft)["document"]["secret_references"] == mixed

    if cli:
        env = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
        env.update(TIXOLOGY_SECRET_KEY=SECRET, XDG_CONFIG_HOME=str(directory / "config"),
                   XDG_STATE_HOME=str(directory / "cli-state"))

        def tix(*args, body=None):
            result = subprocess.run(
                [cli, "--origin", origin, "--project", "secret-authoring", *args], cwd=directory,
                env=env, input=json.dumps(body) if body is not None else "", text=True,
                capture_output=True, timeout=10, check=True,
            )
            return json.loads(result.stdout)

        assert tix("secrets", "authoring-policy") == send("GET", policy_route)
        assert tix("secrets", "authoring-preview", "-", body={"path": path, "document": draft})[
            "secret_references"] == mixed
        template = tix("template", "task", "--path", path, "--secret-reference", "publish",
                       "--execution-requirements", json.dumps(requirements))
        assert template["secret_references"] == effective(["publish"], ["compile", "publish"])
        assert template["execution_requirements"] == requirements
        assert "secret_references" not in tix("template", "task")
        assert create("templated", "/task/build/templated/", template)["document"] == template
        capture_args = ("add", "Capture fixture", "--parent", "mixed", "--secret-reference", "publish",
                        "--execution-requirements", json.dumps(requirements), "--key", "secret-authoring-capture")
        capture_preview = tix(*capture_args, "--dry-run")
        assert capture_preview["secret_references"] == effective(["publish"], ["compile", "publish"])
        send("GET", "/nodes/" + capture_preview["id"], expect=404)
        captured = tix(*capture_args)
        assert captured["secret_references"] == capture_preview["secret_references"]
        captured_document = send("GET", "/nodes/" + captured["id"])["document"]
        assert captured_document["secret_references"] == captured["secret_references"]
        assert captured_document["execution_requirements"] == requirements

    send("POST", "/grants", {"id": "fixture-suggest", "parent_id": "root-task", "recipient": BUILDER,
                            "branch": path, "actions": ["read", "suggest"]}, expect=201)
    proposed = send("POST", "/tasks/add", {"parent": "mixed", "title": "Suggest fixture capture",
                                           "secret_references": ["publish"], "execution_requirements": requirements},
                    actor=2, expect=201)
    assert proposed["mode"] == "suggest"
    proposal_path = "/proposals/" + proposed["proposal_id"]
    proposal = send("GET", proposal_path)
    assert proposal["change"]["ticket_fields"]["execution_requirements"] == requirements
    assert proposal["change"]["ticket_fields"]["secret_references"] == {"explicit": ["publish"]}
    send("POST", proposal_path + "/approve")
    proposed_document = send("GET", "/nodes/" + proposed["id"])["document"]
    assert proposed_document["execution_requirements"] == requirements
    assert proposed_document["secret_references"] == effective(["publish"], ["compile", "publish"])

    beads = {"destination": "/task/build/imported/", "source": "external", "format": "beads"}
    bead = {"id": "bead-1", "title": "Imported fixture", "status": "open"}
    send("POST", "/imports", beads | {"content": json.dumps(bead | malformed)}, expect=400)
    invalid_bead = bead | {"execution_requirements": {"harness": []}}
    send("POST", "/imports", beads | {"content": json.dumps(invalid_bead)}, expect=400)
    imported = send("POST", "/imports", beads | {"content": json.dumps(bead | {
        "execution_requirements": requirements})}, expect=200)
    assert imported["created"] == 1
    assert send("POST", "/imports", beads | {"content": json.dumps(bead | {
        "execution_requirements": requirements})})["skipped"] == 1

    plan = {
        "version": 1, "operation_key": "secrets-for-build", "phase": {"id": "new-build", "path": "/task/build/new/"},
        "tasks": [
            {"local_id": "defaults", "title": "Apply inherited references", "document": {
                "issue_type": "task", "description": "Build the flight fixture.", "acceptance_criteria": ["Fixture builds."]}},
            {"local_id": "extra", "title": "Apply extra references", "document": {
                "issue_type": "task", "description": "Publish the flight fixture.", "acceptance_criteria": ["Fixture is published."],
                "secret_references": {"explicit": ["publish"]}, "execution_requirements": requirements}},
        ],
    }
    plan_preview = send("POST", "/phases/plan/preview", plan)
    assert plan_preview["secret_references"] == {
        "defaults": effective([], ["compile"]),
        "extra": effective(["publish"], ["compile", "publish"]),
    }
    send("GET", "/nodes/" + plan_preview["task_ids"]["extra"], expect=404)

    send("PUT", policy_route, policy | {"expected_revision": 1, "defaults": {}})
    send("POST", "/phases/plan", plan | {"expected_digest": plan_preview["digest"]}, expect=409)
    plan_preview = send("POST", "/phases/plan/preview", plan)
    plan_reply = send("POST", "/phases/plan", plan | {"expected_digest": plan_preview["digest"]}, expect=201)
    assert plan_reply == plan_preview
    planned_document = send("GET", "/nodes/" + plan_reply["task_ids"]["extra"])["document"]
    assert planned_document["secret_references"] == effective(["publish"], ["publish"])
    assert planned_document["execution_requirements"] == requirements

    assert send("GET", "/nodes/inherited")["document"]["secret_references"] == effective([], ["compile"])
    update = {"expected_version": inherited["version"], "document": inherited["document"]}
    assert send("POST", preview, {"ticket": "inherited", "document": inherited["document"]})[
        "secret_references"] is None
    inherited = send("PUT", "/nodes/inherited", update)
    assert "secret_references" not in inherited["document"]
    for _ in range(2):
        node = send("GET", "/nodes/mixed")
        reply = send("PUT", "/nodes/mixed", {"expected_version": node["version"],
                                             "document": {"description": "Revised fixture"}})
        assert reply["document"]["secret_references"] == mixed
    claimed = create("claimed", "/task/build/claimed/", draft)
    lease = send("POST", "/tasks/claimed/claim", {"lease_seconds": 60})
    scoped_catalog = "/tasks/claimed/secrets?lease_generation=" + lease["generation"]
    pinned = scoped_catalog + "&revision=" + str(lease["revision"])
    assert send("GET", pinned) == {"revision": lease["revision"], "expires_at": lease["expires_at"],
                                   "required": ["compile", "publish"], "catalog": []}
    send("GET", pinned, actor=2, expect=403)
    for invalid_revision in ("0", "-1", "unknown", "1&revision=1"):
        send("GET", scoped_catalog + "&revision=" + invalid_revision, expect=400)
    changed = send("PUT", "/nodes/claimed", {"revision": lease["revision"], "lease_token": lease["token"],
                                            "document": {"description": "Revised under an active lease",
                                                         "execution_requirements": requirements}})
    send("GET", pinned, expect=409)
    assert changed["revision"] > lease["revision"]
    assert changed["document"]["secret_references"] == mixed
    assert changed["document"]["execution_requirements"] == requirements
    rejected = {"revision": changed["revision"], "lease_token": lease["token"],
                "document": {"execution_requirements": {"harness": []},
                             "secret_references": {"explicit": ["publish"]}}}
    send("PUT", "/nodes/claimed", rejected, expect=400)
    assert send("GET", "/nodes/claimed")["document"] == changed["document"]
    send("PUT", policy_route, policy | {"expected_revision": 2, "enabled": False})
    create("disabled", path + "disabled/", draft, expect=400)
    assert create("disabled-plain", "/task/build/plain/")["document"] is None
    node = send("GET", "/nodes/mixed")
    assert node["document"]["secret_references"] == mixed
    edited = send("PUT", "/nodes/mixed", {"expected_version": node["version"], "document": node["document"]})
    assert "secret_references" not in edited["document"]
    revised = send("POST", "/nodes/claimed/external-references", {
        "revision": changed["revision"], "leaseToken": lease["token"],
        "reference": {"relation": "trackedAs", "target": "https://example.test/build-fixture", "label": "Build fixture"},
    })
    assert revised["revision"] > changed["revision"]
    assert "secret_references" not in send("GET", "/nodes/claimed")["document"]

    references = {f"ref-{index:02}": f"Fixture purpose {index:02}" for index in range(64)}
    paths = {f"/task/limit-{index:03}/": ["ref-00"] for index in range(128)}
    paths["/task/limit-000/"] = list(references)
    bounded = {"expected_revision": 3, "enabled": True, "references": references, "defaults": paths}
    send("PUT", policy_route, bounded | {"references": references | {"extra": "Over the limit"}}, expect=400)
    send("PUT", policy_route, bounded | {"defaults": paths | {"/task/extra/": ["ref-00"]}}, expect=400)
    send("PUT", policy_route, bounded)
    start = perf_counter()
    for _ in range(20):
        previewed = send("POST", preview, {"path": "/task/limit-000/qualify/"})
        assert len(previewed["secret_references"]["effective"]) == 64
    print(f"20 previews with 64 references and 128 paths in {1000 * (perf_counter() - start):.1f} ms")


def main():
    from run import native, suite_worker

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, choices=("sqlite", "workerd"))
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--worker-config", type=Path)
    args = parser.parse_args()
    host = native if args.host == "sqlite" else suite_worker()
    options = {"executable": args.native_bin} if args.host == "sqlite" else {"config": args.worker_config}
    signer = build_signer()
    with TemporaryDirectory(prefix="task-secret-authoring-") as state:
        with host(state, **options) as origin:
            start = perf_counter()
            exercise(origin, signer, args.cli.resolve() if args.cli else None, Path(state))
            print(f"{args.host} authoring cases passed in {1000 * (perf_counter() - start):.1f} ms")


if __name__ == "__main__":
    main()
