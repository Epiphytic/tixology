"""Verify signed execution briefs on SQLite and local workerd."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from time import perf_counter

from run import ROOT, native, suite_worker
from signing import OPERATOR, build_signer
from slot2_exact_claim import BUILDER, OTHER, SPLIT, signed


PROJECT = "/projects/ak05-brief"
REQUEST = {"lease_seconds": 120, "execution_brief": "execution-brief-v1"}
TASK = "/tasks/output"
REPORT_FIELDS = ("completed", "remaining", "next_action", "failed_attempts", "blockers", "verification", "state")
FIXTURE = json.loads((ROOT / "qa/fixtures/execution-brief-v1.json").read_text())


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def verify(envelope, *, project=PROJECT):
    payload = envelope["payload"]
    assert envelope == {"payload": payload, "sha256": sha256(wire(payload)).hexdigest()}
    assert payload["format"] == REQUEST["execution_brief"]
    assert payload["project"] == project.split("/")[-1]
    assert set(FIXTURE["fresh"]["payload"]) <= payload.keys()
    return payload


def exercise(origin, signer):
    def send(method, route, body=None, **kwargs):
        return signed(origin, signer, method, PROJECT + route, body, **kwargs)

    def node(id, path, **document):
        return send("POST", "/nodes", {"id": id, "path": path, "title": id,
                                        "document": document}, expect=201)

    def grant(id, branch, recipient, actions):
        send("POST", "/grants", {"id": id, "parent_id": "root-" + branch.split("/")[1],
                                 "recipient": recipient, "branch": branch,
                                 "actions": actions}, expect=201)

    def edge(from_id, to_id, kind):
        send("POST", "/edges", {"from_id": from_id, "to_id": to_id, "kind": kind}, expect=201)

    def read(id, actor=2, expect=200):
        return send("GET", f"/tasks/{id}/execution-brief", actor=actor, expect=expect)

    def checkpoint(route, claim, id):
        report = FIXTURE["resume"]["payload"]["progress"]["handoff"]
        payload = {key: claim[key] for key in ("token", "claim_id", "generation", "revision")}
        payload["progress"] = {key: report[key] for key in REPORT_FIELDS} | {
            "expected_sequence": 0, "blockers": ["Runner unavailable."],
            "verification": [{"result": "Failure reproduced.", "evidence": ["job-8"]}],
            "state": report["state"] | {"pr": "https://example.test/pull/7"},
        }
        return send("POST", f"{route}/detached-review/checkpoint",
                    payload | {"operation_id": id}, actor=2)["handoff"]

    def promote(id, file, requirement):
        return send("POST", f"/rules/{id}/promote", {"expected_revision": 0,
                    "selector": {"file": file}, "requirements": [requirement]}, expect=201)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    grant("build-output", "/task/output/", BUILDER, ["read", "claim"])
    grant("race-output", "/task/output/", SPLIT, ["read", "claim"])
    grant("prereq", "/task/dep/", BUILDER, ["read"])
    grant("rule-access", "/spec/rules/pair/", BUILDER, ["read"])
    grant("make-access", "/spec/rules/make/", BUILDER, ["read"])
    grant("spec-access", "/spec/manual/", BUILDER, ["read"])
    grant("outside", "/task/outside/", OTHER, ["read", "claim"])
    grant("race-policy", "/spec/rules/pair/", SPLIT, ["read"])
    grant("race-make", "/spec/rules/make/", SPLIT, ["read"])
    grant("race-manual", "/spec/manual/", SPLIT, ["read"])

    template = FIXTURE["fresh"]["payload"]["task"]["document"] | {
        "ticket_schema_version": 1,
        "issue_type": "bug",
        "acceptance_criteria": ["Compare the exact bytes.", "Compare the exact bytes."],
        "required_skills": ["output-fixture", "output-fixture", "review-evidence"],
        "files": ["Makefile", "Makefile"],
        "external_ref": "https://example.test/old",
        "externalReferences": [{"target": "https://example.test/current", "relation": "references",
                                "label": "Reviewed specification"}],
    }
    node("output", "/task/output/", **(template | {
        "affected": {"files": ["src/out.rs"]},
        "workflow": {"role": "builder", "steps": ["test", "fix", "review"]},
        "required_references": [{"kind": "memory", "id": "required"}],
        "unicode": {"Ω": "newline\n\u0000   😀", "😀": "payload"},
    }))
    node("manual", "/spec/manual/", description="Pinned requirement with full body.")
    node("legacy-rule", "/spec/rules/legacy-rule/", description="Preserve LF output.")
    grant("legacy-rule", "/spec/rules/legacy-rule/", BUILDER, ["read"])
    node("secret", "/spec/secret/", description="PRIVATE-SPEC-MARKER")
    node("dep", "/task/dep/", outcome="Predecessor outcome")
    node("outside", "/task/outside/", description="PRIVATE-TICKET-MARKER")
    node("exact", "/task/exact/", **template)
    edge("output", "manual", "references")
    edge("output", "secret", "references")
    dependency = send("POST", "/tasks/dep/claim", {"lease_seconds": 120})
    send("POST", "/tasks/dep/complete", {"token": dependency["token"], "revision": dependency["revision"]})
    edge("output", "dep", "depends_on")
    for id, body in (("required", "Required signed evidence"), ("optional", "OPTIONAL-MEMORY-MARKER")):
        send("POST", f"/memory/{id}", {"body": body, "confidence": "observation",
                                      "scope": {"tickets": ["output"]}}, expect=201)
    promote("make", "Makefile", {"kind": "test", "test": "make-check"})
    promote("pair", "src/out.rs", {"kind": "paired_file_edit", "file": "docs/out.md"})
    promote("irrelevant", "other.rs", {"kind": "paired_file_edit", "file": "PRIVATE-RULE-MARKER"})

    for actor in (2, 3):
        read("output", actor, 404)
    start = perf_counter()
    try:
        fresh = send("POST", "/tasks/claim-next", REQUEST, actor=2)
    except AssertionError as error:
        raise AssertionError("claim-next must negotiate an execution brief") from error
    acquired_ms = (perf_counter() - start) * 1000
    envelope = fresh["execution_brief"]
    payload = verify(envelope)
    assert set(fresh).isdisjoint({"context", "intake", "handoff"})
    assert payload["generation"] == fresh["generation"] and payload["revision"] == fresh["revision"]
    assert payload["task"]["id"] == "output" and payload["task"]["status"] == "claimed"
    assert payload["task"]["document"]["criteria"] == template["criteria"]
    requirements = payload["requirements"]
    assert requirements["source"] == {"ticket": "output", "revision": fresh["revision"], "schema": "v1"}
    assert requirements["fields"]["issue_type"] == "/task/document/issue_type"
    assert requirements["criteria"] == ["/task/document/acceptance_criteria/0"]
    assert requirements["skills"] == ["/task/document/required_skills/0", "/task/document/required_skills/2"]
    assert requirements["files"] == ["/task/document/files/0", "/task/document/affected/files/0"]
    assert requirements["references"] == ["/references/0", "/references/1"]
    assert requirements["external_references"] == ["/task/document/externalReferences/0"]
    assert requirements["file_policy"] == "/policy/requirements"
    assert b"output-fixture" not in wire(requirements)
    assert b"PRIVATE" not in wire(requirements)
    assert payload["progress"]["next_action"] == template["first_action"]
    assert payload["workflow"]["steps"] == ["test", "fix", "review"]
    assert [rule["id"] for rule in payload["rules"]] == ["legacy-rule", "make", "pair"]
    assert payload["rules"][0]["authority"] == "pinned-context"
    assert payload["rules"][2]["requirements"][0]["file"] == "docs/out.md"
    assert payload["dependencies"] == []
    assert not any(edge["kind"] == "depends_on" for edge in payload["task"]["edges"])
    assert b"Predecessor outcome" not in wire(payload)
    assert all(text in wire(payload).decode() for text in ("Pinned requirement with full body.", "Required signed evidence"))
    assert all(text not in wire(payload).decode() for text in ("PRIVATE-", "OPTIONAL-MEMORY-MARKER", fresh["token"]))
    assert read("output") == envelope
    read("output", 3, 404)
    read("output", 4, 404)
    checkpoint(TASK, fresh, "output-progress")
    source_comment = send("POST", TASK + "/comment", {"comment": "Remaining: test CRLF"})
    reported = verify(read("output"))
    assert reported["progress"]["remaining"][-1] == "test CRLF"
    assert reported["progress"]["work_reports"][-1]["source"] == f'comment:{source_comment["sequence"]}'
    assert reported["state"]["pr"] == "https://example.test/pull/7"
    assert reported["verification"]["results"] == [{"result": "Failure reproduced.", "evidence": ["job-8"]}]
    assert reported["blockers"] == ["Runner unavailable."]
    assert reported["requirements"] == requirements
    assert wire(reported).count(b"Failure reproduced.") == 1
    assert "comments" not in reported["progress"]
    assert "remaining" not in reported["progress"]["handoff"]
    status = send("GET", TASK + "/status")
    send("POST", "/grants/rule-access/revoke")
    read("output", 2, 403)
    send("POST", "/tasks/claim-next", REQUEST, actor=2, expect=403)
    assert send("GET", TASK + "/status") == status
    grant("rule-access-restored", "/spec/rules/pair/", BUILDER, ["read"])

    send("PATCH", "/nodes/legacy-rule", {"expected_version": 1, "document": {"description": "Live rule change"}})
    send("PATCH", "/nodes/manual", {"expected_version": 1, "document": {"description": "Live manual change"}})
    proposal = send("PATCH", "/nodes/output", {"revision": fresh["revision"],
                     "document": template | {"description": "Pending new assignment",
                                               "acceptance_criteria": "Approve the new output."}})
    pending = verify(read("output"))
    assert pending["task"]["document"] == payload["task"]["document"]
    assert pending["requirements"] == requirements
    change, = pending["pending_changes"]
    assert change["revision"] == proposal["pending_revision"]["revision"]
    assert change["task"]["document"] == proposal["pending_revision"]["task"]["document"]
    assert "secret" not in [edge["to_id"] for edge in change["task"]["edges"]]
    assert pending["input_revisions"]["pinned"] == payload["revision"]
    assert pending["input_revisions"]["pending"] == proposal["pending_revision"]["revision"]
    assert pending["progress"]["next_action_source"] == f'task:{pending["input_revisions"]["pending"]}'
    assert b"Live manual change" not in wire(pending)
    rule, = (rule for rule in pending["rules"] if rule["id"] == "legacy-rule")
    assert (rule["version"], rule["live_version"]) == (1, 2)
    assert rule["document"]["description"] == "Preserve LF output."
    manual, = (ref for ref in pending["references"] if ref["id"] == "manual")
    assert (manual["source"], manual["version"], manual["live_version"]) == ("pinned", 1, 2)
    send("POST", TASK + "/ack", {"revision": pending["input_revisions"]["pending"], "token": fresh["token"]}, actor=2)
    resumed = send("POST", "/tasks/claim-next", REQUEST, actor=2)
    assert resumed["resumed"] and resumed["generation"] == fresh["generation"]
    revised_brief = verify(resumed["execution_brief"])
    assert b"Pending new assignment" in wire(revised_brief)
    assert revised_brief["requirements"]["criteria"] == ["/task/document/acceptance_criteria"]
    assert revised_brief["requirements"]["source"]["revision"] == pending["input_revisions"]["pending"]

    grant("exact", "/task/exact/", BUILDER, ["read", "claim"])
    detail = {"operation_id": "a" * 64, "path": "/task/exact/", "signer": BUILDER,
              "grant": "exact", "version": 1, "previous_generation": None}
    exact_start = perf_counter()
    exact = send("POST", "/tasks/exact/claim", REQUEST | {"exact": detail}, actor=2, raw=True)
    exact_ms = (perf_counter() - exact_start) * 1000
    exact_body = json.loads(exact)
    exact_brief = verify(exact_body["execution_brief"])
    assert exact_brief["task"]["document"]["criteria"] == template["criteria"]
    assert exact_brief["requirements"]["criteria"] == requirements["criteria"]
    assert exact_brief["requirements"]["source"]["ticket"] == "exact"
    checkpoint("/tasks/exact", exact_body, "exact-progress")
    assert send("POST", "/tasks/exact/claim", REQUEST | {"exact": detail}, actor=2, raw=True) == exact
    assert verify(read("exact"))["blockers"] == ["Runner unavailable."]
    send("POST", "/tasks/exact/claim", {"lease_seconds": 120, "exact": detail}, actor=2, expect=409)
    send("POST", "/grants/exact/revoke")
    read("exact", 2, 404)
    send("POST", "/tasks/exact/claim", REQUEST | {"exact": detail}, actor=2, expect=404)

    send("POST", "/memory/outside-only", {"body": "PRIVATE-MEMORY-MARKER",
                                         "confidence": "observation",
                                         "scope": {"tickets": ["outside"]}}, expect=201)
    for name, reference in (("missing", "absent"), ("restricted", "outside-only")):
        node(name, f"/task/{name}/", required_references=[{"kind": "memory", "id": reference}])
        grant(name, f"/task/{name}/", BUILDER, ["read", "claim"])
        response = send("POST", f"/tasks/{name}/claim", REQUEST, actor=2, expect=409)
        assert response == {"error": "required execution brief reference is unavailable"}
        assert send("GET", f"/tasks/{name}/status")["status"] == "open"

    def large_case(id, count):
        path = f"/task/{id}/"
        node(id, path, **template)
        grant(id, path, BUILDER, ["read", "claim"])
        for number in range(count):
            name = f"{id}-ref-{number}"
            node(name, f"/spec/manual/{name}/", description=str(number) + "x" * 42000)
            edge(id, name, "references")
        start = perf_counter()
        return start, f"/tasks/{id}/claim"

    started, path = large_case("large", 3)
    large = verify(send("POST", path, REQUEST, actor=2)["execution_brief"])
    assert len(large["references"]) == 3
    assert all(len(ref["document"]["description"]) == 42001 for ref in large["references"])
    large_ms = (perf_counter() - started) * 1000
    _, path = large_case("oversized", 13)
    send("POST", path, REQUEST, actor=2, expect=413)
    assert send("GET", "/tasks/oversized/status")["status"] == "open"
    legacy = send("POST", path, {"lease_seconds": 120}, actor=2)
    assert "context" in legacy and "execution_brief" not in legacy and "requirements" not in legacy
    assert legacy["task"]["document"]["required_skills"] == template["required_skills"]
    status = send("GET", "/tasks/oversized/status")
    read("oversized", 2, 413)
    assert send("GET", "/tasks/oversized/status") == status

    node("race", "/task/output/race/", **template)
    barrier = Barrier(2)

    def contender(actor):
        barrier.wait(timeout=10)
        return send("POST", "/tasks/race/claim", REQUEST, actor=actor, expect=(200, 409))

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(contender, (2, 4)))
    [winner] = [response for response in responses if "execution_brief" in response]
    assert verify(winner["execution_brief"])["generation"] == winner["generation"]
    status = send("GET", "/tasks/race/status")
    assert status["generation"] == winner["generation"]

    comparable = dict(payload)
    comparable.pop("generation")
    for rule in comparable["rules"]:
        rule.pop("event_id", None)
        rule.pop("effective_at", None)
    comparable["references"] = [
        {key: value for key, value in ref.items() if key not in ("created_at", "expires_at")}
        for ref in comparable["references"]
    ]
    for dependency in comparable["dependencies"]:
        dependency.pop("completed_at", None)
    print(json.dumps({"parity_sha256": sha256(wire(comparable)).hexdigest(),
                      "claim_ms": round(acquired_ms, 2), "exact_ms": round(exact_ms, 2),
                      "large_ms": round(large_ms, 2), "large_bytes": len(wire(large))}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("native", "workerd"), required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="ak05-state-", dir=ROOT) as directory:
        host = (native(Path(directory), executable=args.native) if args.host == "native"
                else suite_worker()(Path(directory), config=args.worker_config))
        with host as origin:
            exercise(origin, args.signer or build_signer())


if __name__ == "__main__":
    main()
