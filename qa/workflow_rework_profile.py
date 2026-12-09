"""Measure replacement attempts and replay on disposable local SQLite hosts."""

import argparse
from contextlib import closing
import hashlib
import http.client
import json
import math
from pathlib import Path
import sqlite3
import tempfile
import time
from urllib.parse import urlsplit

from run import ROOT, native, worker
from signing import OPERATOR, authorize


WORKFLOW = "https://tixology.dev/workflows/predetermined-tree"
BUILD = "https://tixology.dev/workflows/reviewed-build#"
DIGEST = "cb0749320724c855fcf16228d7fddb0b2c5f66f663d8c92536cb1b58ee12aee8"
PROJECT = "/projects/rework-profile"
BRANCH = "/task/release/"
PHASE_REVIEWER = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
BUILDER = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
ONTOLOGY = "e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13"
TECHNICAL = "2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4"
ISSUER = "fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556"
BASE = "a" * 40
PATCH = (ROOT / "qa/fixtures/workflow-builder.patch").read_text()


def signed(origin, signer, method, target, body=None, *, actor=1, expect=200, raw=False):
    request = json.dumps(body, separators=(",", ":")).encode() if body is not None else None
    headers = {
        "Authorization": authorize(signer, origin, method, target, request, f"{actor:064x}"),
    }
    if request is not None:
        headers["Content-Type"] = "application/json"
    dest = urlsplit(origin)
    with closing(http.client.HTTPConnection(dest.hostname, dest.port, timeout=10)) as conn:
        conn.request(method, target, request, headers)
        response = conn.getresponse()
        data = response.read()
        reply = json.loads(data)
    valid_statuses = expect if isinstance(expect, tuple) else (expect,)
    assert response.status in valid_statuses, (target, response.status, reply)
    return data if raw else reply


def bootstrap(send, *, digest=DIGEST, phase=True):
    send("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expect=201)
    if phase:
        send("POST", PROJECT + "/phases", {"id": "release", "path": BRANCH}, expect=201)
    for name, actor, actions, delegable in [
        ("phase-reviewer", PHASE_REVIEWER, ["read", "approve"], False),
        ("issuer", ISSUER, ["read", "claim", "write"], True),
        ("ontology-review", ONTOLOGY, ["read", "approve"], False),
        ("technical-review", TECHNICAL, ["read", "approve"], False),
    ]:
        send("POST", PROJECT + "/grants",
             {"id": name, "parent_id": "root-task", "recipient": actor, "branch": BRANCH,
              "actions": actions, "delegable": delegable}, expect=201)
    send("POST", PROJECT + "/phases/authority", {"grant": "phase-reviewer"}, expect=201)
    for stage in ["ontology", "technical"]:
        send("POST", PROJECT + "/workflow/review-authority",
             {"grant": f"{stage}-review", "stage": stage}, expect=201)
    send("POST", PROJECT + "/workflow/activations",
         {"workflow": WORKFLOW, "digest": digest, "expected_generation": 0,
          "idempotency_key": "activate-rework"})


def grant_request(task, revision, rejection=None, *, digest=DIGEST):
    scope = {"task": task, "digest": digest, "revision": revision}
    body = {"assignee": BUILDER, "nogrants": True,
            "grants": [{"action": action, "branch": f"{BRANCH}{task}/"}
                       for action in ["claim", "read"]]}
    if rejection is None:
        body.update(idempotency_key=f"initial-provision-{task}", workflow_enrollment=scope)
    else:
        previous = rejection["attempt"]
        scope.update(rejected_attempt=previous, next_attempt=previous + 1,
                     rejection_event_id=rejection["event_id"], expected_binding_generation=0)
        body.update(idempotency_key=f"replacement-provision-{task}-{previous + 1}",
                    workflow_rework=scope)
    return body


def initial_attempt(send, task):
    prefix = f"{PROJECT}/tasks/{task}"
    send("POST", PROJECT + "/nodes", {"id": task, "path": f"{BRANCH}{task}/", "title": task}, expect=201)
    send("POST", prefix + "/accept", {"workflow_digest": DIGEST, "enrollment_issuer": ISSUER})
    return enroll_initial_attempt(send, task)


def enroll_initial_attempt(send, task, *, digest=DIGEST):
    prefix = f"{PROJECT}/tasks/{task}"
    path = prefix + "/workflow"
    revision = send("GET", path)["work_revision"]
    send("POST", path + "/events",
         {"workflow_digest": digest, "expected_revision": revision,
          "expected_state": BUILD + "phase-dependency-review",
          "transition": BUILD + "accept-phase-transition", "idempotency_key": "phase-intake"}, actor=2)
    granted = send("POST", PROJECT + "/tasks/provision", grant_request(task, revision, digest=digest), actor=6, expect=201)
    grant = granted["grants"][0]["id"]
    enrollment = send("POST", path + "/events",
                      {"workflow_digest": digest, "expected_revision": revision,
                       "expected_state": BUILD + "enrollment", "transition": BUILD + "enroll-transition",
                       "enrollment_grant_id": grant, "idempotency_key": "initial-enrollment"}, actor=3)
    return path, revision, grant, enrollment


def build_artifact(send, path, revision, grant, attempt, *, digest=DIGEST, artifact=None):
    claim = send("POST", path + "/leases",
                 {"workflow_digest": digest, "expected_revision": revision,
                  "expected_state": BUILD + "artifact-ready", "role": BUILD + "builder",
                  "attempt": attempt, "enrollment_grant_id": grant, "lease_seconds": 300,
                  "expected_generation": 0, "idempotency_key": f"builder-claim-{attempt}"}, actor=3)
    assert claim["expires_at"] - claim["recorded_at"] == 300_000_000
    if artifact is None:
        patch = PATCH + "\n" * (attempt - 1)
        artifact = {"base": BASE, "head": f"{attempt:040x}", "patch": patch,
                    "sha256": hashlib.sha256(patch.encode()).hexdigest()}
    receipt = send("POST", f"{path}/attempts/{attempt}/events",
                   {"workflow_digest": digest, "expected_revision": revision,
                    "expected_state": BUILD + "artifact-ready", "role": BUILD + "builder",
                    "transition": BUILD + "submit-transition", "enrollment_grant_id": grant,
                    "lease_generation": claim["generation"], "artifact": artifact,
                    "idempotency_key": f"builder-submit-{attempt}"}, actor=3)
    return artifact, receipt


def review_request(send, path, revision, attempt, enrollment, artifact, receipt,
                   *, ontology=None, request_changes=False, digest=DIGEST):
    stage, actor, source = ("ontology", 4, "ontology-ready") if ontology is None else (
        "technical", 5, "technical-review-ready"
    )
    common = {"workflow_digest": digest, "expected_revision": revision,
              "expected_state": BUILD + source, "role": BUILD + f"{stage}-reviewer",
              "review_grant_id": f"{stage}-review", "enrollment_event_id": enrollment["event_id"]}
    lease_body = {**common, "attempt": attempt, "artifact_event_id": receipt["event_id"],
                  "expected_generation": 0, "lease_seconds": 300,
                  "idempotency_key": f"claim-{stage}-{attempt}"}
    proof = {"artifact_event_id": receipt["event_id"], "base": artifact["base"], "head": artifact["head"],
             "sha256": artifact["sha256"], "verification": "localGitDiff", "findings": "Review fixture"}
    if ontology is not None:
        lease_body["ontology_event_id"] = ontology["event_id"]
        proof["ontology_event_id"] = ontology["event_id"]
    lease = send("POST", path + "/review-leases", lease_body, actor=actor)
    outcome = f"request-{stage}-changes" if request_changes else f"approve-{stage}"
    decision = {**common, "transition": BUILD + outcome + "-transition",
                "lease_generation": lease["generation"], "review": proof,
                "idempotency_key": f"decide-{stage}-{attempt}"}
    return actor, decision


def enrollment_request(revision, rejection, grant):
    return {"workflow_digest": DIGEST, "expected_state": BUILD + "rework-enrollment",
            "expected_revision": revision, "rejected_attempt": rejection["attempt"],
            "rejection_event_id": rejection["event_id"], "enrollment_grant_id": grant,
            "idempotency_key": f"replacement-enrollment-{rejection['attempt'] + 1}"}


def finish_reviews(send, path, revision, enrollment, artifact, receipt):
    route = path + "/attempts/2/reviews"
    actor, request = review_request(send, path, revision, 2, enrollment, artifact, receipt)
    ontology = send("POST", route, request, actor=actor)
    technical_actor, technical = review_request(
        send, path, revision, 2, enrollment, artifact, receipt, ontology=ontology
    )
    approved = send("POST", route, technical, actor=technical_actor)
    assert approved["ontology_event"] == ontology["event_id"]
    assert approved["to_state"] == BUILD + "integration-ready"
    return technical, approved


def check_attempt_cap(send):
    name = "attempt-cap"
    path, revision, grant, enrollment = initial_attempt(send, name)
    for attempt in range(1, 9):
        artifact, built = build_artifact(send, path, revision, grant, attempt)
        actor, reject = review_request(
            send, path, revision, attempt, enrollment, artifact, built, request_changes=True
        )
        target = f"{path}/attempts/{attempt}/reviews"
        if attempt == 8:
            status = send("GET", path, actor=actor)
            blockers = {step["transition"]: step["unavailable"] for step in status["steps"]}
            assert blockers[BUILD + "request-ontology-changes-transition"] == "attempt_limit_reached"
            send("POST", target, reject, actor=actor, expect=409)
            reject.update(transition=BUILD + "approve-ontology-transition", idempotency_key="cap-approval")
            ontology = send("POST", target, reject, actor=actor)
            actor, approval = review_request(
                send, path, revision, attempt, enrollment, artifact, built, ontology=ontology
            )
            assert send("POST", target, approval, actor=actor)["to_state"] == BUILD + "integration-ready"
            assert len(send("GET", path, actor=actor)["attempts"]) == 8
            return
        rejection = send("POST", target, reject, actor=actor)
        granted = send("POST", PROJECT + "/tasks/provision", grant_request(name, revision, rejection),
                       actor=6, expect=201)
        grant = granted["grants"][0]["id"]
        enrollment = send("POST", f"{path}/attempts/{attempt + 1}/enroll",
                          enrollment_request(revision, rejection, grant), actor=3)


def reject_legacy_pin_advance(state, task):
    paths = set(Path(state).rglob("*.sqlite")) | set(Path(state).rglob("*.sqlite3"))
    for path in sorted(paths):
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=rw", uri=True)) as db:
            db.execute("PRAGMA query_only = ON")
            if not db.execute(
                "SELECT 1 FROM sqlite_schema WHERE name = 'workflow_attempt_pin_applications'"
            ).fetchone():
                continue
            with closing(sqlite3.connect(":memory:")) as copy:
                db.backup(copy)
                current = copy.execute(
                    "SELECT state FROM task_workflow_pins WHERE task_id = ?", (task,)
                ).fetchone()
                assert current == (BUILD + "artifact-ready",), current
                try:
                    copy.execute("UPDATE task_workflow_pins SET state = ? WHERE task_id = ?",
                                 (BUILD + "ontology-ready", task))
                except sqlite3.IntegrityError:
                    pass
                else:
                    raise AssertionError("Stored prior builder receipt advanced the replacement pin")
            return
    raise AssertionError("Missing project SQLite database")


def run(host, options, signer):
    samples = {phase: [] for phase in ["reject", "provision", "reenroll", "replacement_handoff"]}

    def timed(phase, call):
        begin = time.perf_counter_ns()
        value = call()
        samples[phase].append((time.perf_counter_ns() - begin) / 1_000_000)
        return value

    def client(origin):
        return lambda *parts, **kwargs: signed(origin, signer, *parts, **kwargs)

    with tempfile.TemporaryDirectory(prefix="workflow-rework-profile-") as state:
        with host(state, crash_on_exit=True, **options) as origin:
            send = client(origin)
            bootstrap(send)
            for trial in range(16):
                name = f"profile-{trial}"
                path, revision, grant, enrolled = initial_attempt(send, name)
                old_artifact, old_submit = build_artifact(send, path, revision, grant, 1)
                actor, reject = review_request(
                    send, path, revision, 1, enrolled, old_artifact, old_submit, request_changes=True
                )
                rejection = timed("reject", lambda: send("POST", path + "/attempts/1/reviews", reject, actor=actor))
                assert rejection["to_state"] == BUILD + "rework-enrollment"
                granted = timed("provision", lambda: send(
                    "POST", PROJECT + "/tasks/provision", grant_request(name, revision, rejection),
                    actor=6, expect=201,
                ))
                new_grant = granted["grants"][0]["id"]
                reenrolled = timed("reenroll", lambda: send(
                    "POST", path + "/attempts/2/enroll", enrollment_request(revision, rejection, new_grant), actor=3
                ))
                artifact, receipt = timed("replacement_handoff", lambda: build_artifact(send, path, revision, new_grant, 2))
                finish_reviews(send, path, revision, reenrolled, artifact, receipt)
            path, revision, grant, enrolled = initial_attempt(send, "crash")
            artifact, receipt = build_artifact(send, path, revision, grant, 1)
            actor, reject = review_request(send, path, revision, 1, enrolled, artifact, receipt, request_changes=True)

        with host(state, crash_on_exit=True, **options) as origin:
            send = client(origin)
            rejection = send("POST", path + "/attempts/1/reviews", reject, actor=actor)
        with host(state, crash_on_exit=True, **options) as origin:
            send = client(origin)
            assert send("POST", path + "/attempts/1/reviews", reject, actor=actor) == rejection
            provision = grant_request("crash", revision, rejection)
            granted = send("POST", PROJECT + "/tasks/provision", provision, actor=6, expect=201)
            new_grant = granted["grants"][0]["id"]
        with host(state, crash_on_exit=True, **options) as origin:
            send = client(origin)
            assert send("POST", PROJECT + "/tasks/provision", provision, actor=6, expect=201) == granted
            rework = enrollment_request(revision, rejection, new_grant)
            reenrolled = send("POST", path + "/attempts/2/enroll", rework, actor=3)
        reject_legacy_pin_advance(state, "crash")
        with host(state, crash_on_exit=True, **options) as origin:
            send = client(origin)
            assert send("POST", path + "/attempts/2/enroll", rework, actor=3) == reenrolled
            artifact, receipt = build_artifact(send, path, revision, new_grant, 2)
        with host(state, crash_on_exit=True, **options) as origin:
            send = client(origin)
            fetched = send("GET", path + "/attempts/2/artifact/" + artifact["sha256"], actor=4)
            assert fetched["event_id"] == receipt["event_id"]
            approval, approved = finish_reviews(send, path, revision, reenrolled, artifact, receipt)
        with host(state, **options) as origin:
            send = client(origin)
            assert send("POST", path + "/attempts/2/reviews", approval, actor=5) == approved
            check_attempt_cap(send)
            assert send("GET", PROJECT + "/tasks/ready", actor=3) == []

    p95 = {phase: sorted(values)[math.ceil(0.95 * len(values)) - 1] for phase, values in samples.items()}
    print(json.dumps({"tasks": 18, "attempts": 42, "samples_each": 16, "p95_ms": p95, "attempt_cap": 8,
                      "sigkill_at_six_boundaries": True, "old_receipt_cannot_apply": True},
                     sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("host", choices=("native", "worker"))
    parser.add_argument("signer", type=Path)
    parser.add_argument("--native-binary", type=Path)
    parser.add_argument("--worker-config", type=Path)
    args = parser.parse_args()
    if args.host == "native" and not args.native_binary:
        parser.error("--native-binary is required")
    if args.host == "worker" and not args.worker_config:
        parser.error("--worker-config is required")
    host = native if args.host == "native" else worker
    options = ({"executable": args.native_binary.resolve()} if args.host == "native"
               else {"config": args.worker_config.resolve()})
    run(host, options, args.signer.resolve())
