"""Verify signed staged integration on disposable SQLite and local workerd hosts.

Build preview hosts at schema 65 and at the candidate. Set the qualification
build values from workflow_lifecycle_first_event and enable working roles.
Supply candidate default builds to check that their write routes stay closed.
Set PYTHONPATH to crates/native/scripts. Use the disposable fixture signer.
Use --expect-red with the schema 65 builds to reproduce the missing handoff.
"""

import argparse
from base64 import b64decode
import hashlib
import http.client
import json
import os
from select import select
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time
from urllib.parse import urlsplit

import workflow_integration_preview as legacy
from rdf_revision_index import latest_schema_version, project_db, schema_version
from run import native, worker
from signing import authorize
from workflow_build_dispatch_preview import artifact
from workflow_integration_preview import INTEGRATOR, MAINTAINER, TARGET
from workflow_lifecycle_first_event import BRANCH, BUILD, PROJECT, WORKFLOW, request
from workflow_rework_profile import TECHNICAL
from workflow_staged_working_roles import DIGEST, builder_to_independent_dispatch
from workflow_squash_integration_preview import VERIFICATION


def designate(send, task, kind, recipient, grant=None, *, status=200):
    grant = grant or f"{task}-{kind}"
    send("POST", PROJECT + "/grants", {
        "id": grant, "parent_id": "root-task", "recipient": recipient,
        "branch": BRANCH + task + "/", "actions": ["read", "approve"], "delegable": False,
    }, status=201)
    assignment = {"task": task, "grant": grant, "kind": kind}
    route = PROJECT + "/workflow/integration-authority"
    receipt = send("POST", route, assignment, status=status)
    if status == 200:
        assert send("POST", route, assignment) == receipt
    else:
        assert receipt == {"error": "workflow integration attempt, state or revision is stale"}
    return grant


def step(send, workflow, transition, actor):
    return next(row for row in send("GET", workflow, actor=actor)["steps"]
                if row["transition"] == BUILD + transition + "-transition")


def prepare(send, *, package=None, intake_setup=None, artifact_override=None, after_commit=None):
    if package is None and intake_setup is None:
        state, _ = builder_to_independent_dispatch(
            send, reviews=True, artifact_override=artifact_override, after_commit=after_commit,
        )
        assert state == BUILD + "ready-to-push"
        task = "working-role-admission-candidate"
        workflow = PROJECT + "/tasks/" + task + "/workflow"
    else:
        options = {"package": package} if package is not None else {}
        route, review = builder_to_independent_dispatch(
            send, reviews=True, pause_technical=True, intake_setup=intake_setup,
            artifact_override=artifact_override, after_commit=after_commit, **options,
        )
        reviewed = send("POST", route, review, actor=5)
        assert reviewed["to_state"] == BUILD + "ready-to-push"
        workflow = route.removesuffix("/attempts/1/reviews")
        task = workflow.split("/")[-2]
    view = send("GET", workflow)
    assert view["workflow"]["state"] == BUILD + "ready-to-push"
    events = {row["transition"]: row["event_id"] for row in view["receipts"]}
    legacy = send("GET", WORKFLOW) if intake_setup is None else None
    return task, workflow, view, events, legacy


def reject_orphan_lease(state, task, revision, grant, expected_error, *, digest=DIGEST, integrator=INTEGRATOR):
    now = int(time() * 1_000_000)
    with closing(sqlite3.connect(project_db(state))) as db:
        db.execute("PRAGMA foreign_keys = ON")
        try:
            with db:
                db.execute("""
                    INSERT INTO workflow_working_role_leases
                        (task_id, role, generation, digest, work_revision, holder, grant_id,
                         event_id, recorded_at, expires_at)
                    VALUES (?, ?, 1, ?, ?, ?, ?, 'fixture-unapproved-integrator', ?, ?)
                    """, (task, BUILD + "integrator", digest, revision, integrator, grant, now, now + 30_000_000))
        except sqlite3.IntegrityError as error:
            assert expected_error in str(error), error
        else:
            raise AssertionError("SQLite committed an orphan integrator lease")
        assert db.execute("SELECT count(*) FROM workflow_working_role_leases WHERE task_id = ? AND role = ?",
                          (task, BUILD + "integrator")).fetchone() == (0,)


def approve_and_claim(send, case, state, *, lease_seconds=300, integrator_recipient=INTEGRATOR,
                      integrator_actor=8, artifact_override=None, pr_number="7"):
    task, workflow, view, events, _ = case
    attempt = workflow + "/attempts/1"
    maintainer = designate(send, task, "maintainer", MAINTAINER)
    integrator = designate(send, task, "integrator", integrator_recipient)
    revision = view["work_revision"]
    workflow_digest = view["workflow"]["digest"]
    reject_orphan_lease(state, task, revision, integrator, "working integration lease requires",
                        digest=workflow_digest, integrator=integrator_recipient)
    send("POST", PROJECT + "/phases/authority", {"grant": integrator}, status=409)
    reviewer = designate(send, task, "integrator", TECHNICAL, "technical-as-integrator")
    shared_actor = designate(send, task, "integrator", MAINTAINER, "maintainer-as-integrator")
    assert "route" not in step(send, workflow, "claim-integration", integrator_actor)
    patch = artifact(1) if artifact_override is None else artifact_override
    common = {"workflow_digest": workflow_digest, "expected_revision": revision}
    evidence = {name + "_event_id": events[BUILD + transition + "-transition"] for name, transition in (
        ("artifact", "submit"), ("ontology", "approve-ontology"), ("technical", "approve-technical"),
    )}
    pull = {"id": "9007199254740995", "number": pr_number, "base_repository_id": TARGET["repository_id"],
            "head_repository_id": TARGET["repository_id"], "target_ref": TARGET["ref"],
            "base": patch["base"], "head": patch["head"], "state": "open"}
    approval = {**common, **evidence, "grant_id": maintainer, "idempotency_key": "allow-exact-pr",
                "integration_target": TARGET, "pull_request": pull}
    approval_route = attempt + "/integration-authorizations"
    send("POST", approval_route, approval, actor=integrator_actor, status=403)
    send("POST", approval_route, {**approval, "technical_event_id": evidence["ontology_event_id"]},
         actor=7, status=409)
    send("POST", approval_route, {**approval, "pull_request": {**pull, "target_ref": "refs/heads/other"}},
         actor=7, status=409)
    approval_raw = send("POST", approval_route, approval, actor=7, raw=True)
    approved = json.loads(approval_raw)
    digest = approved["approval_digest"]
    payload = {key: value for key, value in approved.items() if key != "approval_digest"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    assert digest == hashlib.sha256(b"staged-working-integration-approval/v1\0" + canonical).hexdigest()
    assert approved["artifact_sha256"] == patch["sha256"]
    assert approved["integration_target"] == TARGET and approved["pull_request"] == pull
    assert send("POST", approval_route, approval, actor=7, raw=True) == approval_raw
    context = attempt + "/integration-context/integrator/" + integrator
    assert send("GET", context, actor=integrator_actor)["authorization"] == approved
    send("GET", context, actor=7, status=403)
    send("POST", approval_route, {**approval, "idempotency_key": "duplicate-approval"}, actor=7, status=409)
    reject_orphan_lease(state, task, revision, integrator, "FOREIGN KEY constraint failed", digest=workflow_digest, integrator=integrator_recipient)

    sequence = view["receipts"][-1]["sequence"] + 1
    witness = {**common, "authorization_event_id": approved["event_id"], "approval_digest": digest}
    claim = {**witness, "grant_id": integrator, "expected_generation": 0, "expected_sequence": sequence,
             "lease_seconds": lease_seconds, "idempotency_key": "observe-merge"}
    lease_route = attempt + "/integration-leases"
    hint = step(send, workflow, "claim-integration", integrator_actor)
    assert hint["route"] == lease_route.removeprefix(PROJECT)
    assert hint["approval_digest"] == digest and hint["expected_sequence"] == sequence
    assert all(hint[field] == value for field, value in evidence.items()), hint
    assert "route" not in step(send, workflow, "claim-integration", 5)
    send("POST", lease_route, {**claim, "grant_id": reviewer}, actor=5, status=403)
    send("POST", lease_route, {**claim, "grant_id": shared_actor}, actor=7, status=403)
    send("POST", lease_route, {**claim, "approval_digest": "0" * 64}, actor=integrator_actor, status=409)
    send("POST", lease_route, {**claim, "lease_seconds": 301}, actor=integrator_actor, status=400)
    send("POST", lease_route, {**claim, "expected_sequence": sequence + 1}, actor=integrator_actor, status=409)
    claim_raw = send("POST", lease_route, claim, actor=integrator_actor, raw=True)
    lease = json.loads(claim_raw)
    assert (lease["generation"], lease["sequence"], lease["state"]) == (1, sequence, BUILD + "integrating")
    send("POST", lease_route, {**claim, "idempotency_key": "competing-claim"}, actor=integrator_actor, status=409)

    return {
        "approval": (approval_route, approval, 7, approval_raw), "claim": (lease_route, claim, integrator_actor, claim_raw),
        "merge_route": attempt + "/integrations", "integrator": integrator, "maintainer": maintainer,
        "merge": {**witness, "grant_id": integrator, "expected_sequence": sequence + 1,
                  "lease_event_id": lease["event_id"], "lease_generation": lease["generation"],
                  "idempotency_key": "record-merge", "proof": {
                      "merge_commit": "b" * 40, "merge_parent_count": 1, "first_parent": pull["base"],
                      "target_tip": "c" * 40, "target_contains_merge": True, "merge_tree": "d" * 40,
                      "reviewed_head_tree": "d" * 40, "pull_request_id": pull["id"],
                      "pull_request_number": pull["number"], "base_repository_id": pull["base_repository_id"],
                      "head_repository_id": pull["head_repository_id"], "target_ref": pull["target_ref"],
                      "head": pull["head"], "verification": VERIFICATION,
                  }},
        "approval_at": approved["recorded_at"],
        "expires_at": lease["expires_at"],
    }


@contextmanager
def reject_merge_notification(state):
    with closing(sqlite3.connect(project_db(state))) as conn:
        conn.executescript(
            "CREATE TRIGGER reject_staged_merge_notification BEFORE INSERT ON workflow_handoff_notifications "
            "WHEN NEW.transition LIKE '%#integrate-transition' "
            "BEGIN SELECT RAISE(ABORT, 'integration notification write failed'); END;"
        )
    try:
        yield
    finally:
        with closing(sqlite3.connect(project_db(state))) as conn:
            conn.executescript("DROP TRIGGER reject_staged_merge_notification;")


def without_reply(origin, signer, route, body, *, actor=8, confirm_delivery=False):
    payload = json.dumps(body, separators=(",", ":")).encode()
    address = urlsplit(origin)
    headers = {"Authorization": authorize(signer, origin, "POST", route, payload, f"{actor:064x}"),
               "Content-Type": "application/json"}
    with closing(http.client.HTTPConnection(address.hostname, address.port, timeout=10)) as conn:
        conn.request("POST", route, payload, headers)
        if confirm_delivery:
            readable, _, _ = select([conn.sock], [], [], 10)
            assert readable, "server did not return a response"
    return json.loads(b64decode(headers["Authorization"].removeprefix("Nostr ")))["id"]


def check_reconciliation_guard(state, task, merge):
    with closing(sqlite3.connect(project_db(state))) as db:
        db.execute("PRAGMA foreign_keys = ON")
        event = "fixture-reconciliation"
        insert_proof = "INSERT INTO workflow_working_integration_proofs VALUES (?, ?, ?, ?, ?, ?)"
        proof_binding = (merge["authorization_event_id"], merge["approval_digest"], merge["lease_event_id"])
        try:
            with db:
                db.execute(insert_proof, (task, merge["lease_event_id"], *proof_binding, json.dumps(merge["proof"])))
                raise AssertionError("SQLite let an earlier claim consume the reconciliation proof slot")
        except sqlite3.IntegrityError as error:
            assert "proof must precede its reconciliation event" in str(error), error
        insert_event = """
            INSERT INTO workflow_working_role_events (
                task_id, sequence, digest, work_revision, transition, from_state, to_state, actor,
                grant_id, event_id, request_id, request_digest, lease_role, lease_generation,
                artifact_event_id, recorded_at
            ) SELECT task_id, sequence + 1, digest, work_revision, ?, to_state, ?, actor, grant_id,
                     ?, ?, ?, lease_role, lease_generation, artifact_event_id, ?
              FROM workflow_working_role_events WHERE task_id = ? AND event_id = ?
        """
        params = (BUILD + "integrate-transition", BUILD + "closeout-ready", event, event,
                  "a" * 64, merge["proof"]["reported_merged_at"] * 1_000_000 + 999_999,
                  task, merge["lease_event_id"])
        try:
            with db:
                db.execute(insert_proof, (
                    task, event, *proof_binding, json.dumps({**merge["proof"], "target_ref": "refs/heads/other"}),
                ))
                db.execute(insert_event, params)
                raise AssertionError("SQLite accepted reconciliation for the wrong target branch")
        except sqlite3.IntegrityError as error:
            assert "exact approved target, live lease and merge proof" in str(error), error
        assert db.execute("SELECT count(*) FROM workflow_working_integration_proofs").fetchone() == (0,)


def reconcile(origin, signer, state, workflow, integration):
    send = request(origin, signer)
    route, merge = integration["merge_route"], integration["merge"]
    authorization_second = integration["approval_at"] // 1_000_000
    sleep(max(0, authorization_second + 1 - time() + 0.02))
    merge["proof"]["reported_merged_at"] = int(time())
    before = send("GET", workflow)
    assert before["workflow"]["state"] == BUILD + "integrating"
    hint = step(send, workflow, "integrate", 8)
    assert hint["route"] == route.removeprefix(PROJECT)
    assert hint["lease_event_id"] == merge["lease_event_id"]
    send("POST", route, merge, actor=7, status=403)
    for field, invalid in (("approval_digest", "f" * 64), ("lease_event_id", "other-lease"),
                           ("expected_revision", merge["expected_revision"] + 1),
                           ("expected_sequence", merge["expected_sequence"] + 1)):
        send("POST", route, {**merge, field: invalid}, actor=8, status=409)
    for field, invalid, status in (
        ("target_ref", "refs/heads/other", 409), ("base_repository_id", "2", 409),
        ("head", "f" * 40, 409), ("first_parent", "f" * 40, 409), ("pull_request_id", "2", 409),
        ("target_contains_merge", False, 400), ("merge_parent_count", 2, 400), ("merge_tree", "e" * 40, 400),
    ):
        send("POST", route, {**merge, "proof": {**merge["proof"], field: invalid}}, actor=8, status=status)
    task = workflow.split("/")[-2]
    check_reconciliation_guard(state, task, merge)
    with reject_merge_notification(state):
        send("POST", route, merge, actor=8, status=500)
        assert send("GET", workflow) == before
        with closing(sqlite3.connect(project_db(state))) as db:
            assert db.execute("SELECT count(*) FROM workflow_working_integration_proofs").fetchone() == (0,)
    without_reply(origin, signer, route, merge)
    deadline = monotonic() + 5
    while (after := send("GET", workflow))["workflow"]["state"] != BUILD + "closeout-ready":
        assert monotonic() < deadline, "merge receipt was not committed after disconnect"
        sleep(0.02)
    assert len(after["receipts"]) == len(before["receipts"]) + 1
    return after["receipts"][-1]["event_id"]


def check_schema(state, expected):
    with closing(sqlite3.connect(project_db(state))) as conn:
        assert schema_version(conn) == expected
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []


def exercise(host, options, root, signer, predecessor=None, default=None, unqualified=None):
    state = root / host.__name__
    started = monotonic()
    with host(state, **(predecessor or options), crash_on_exit=True) as origin:
        case = prepare(request(origin, signer))
    check_schema(state, 65 if predecessor else latest_schema_version())
    task, workflow, _, _, older = case
    if unqualified:
        with host(state, **unqualified) as origin:
            send = request(origin, signer)
            designate(send, task, "maintainer", MAINTAINER, "unqualified-maintainer", status=409)
    with host(state, **options, crash_on_exit=True) as origin:
        send = request(origin, signer)
        integration = approve_and_claim(send, case, state)
    with host(state, **options, crash_on_exit=True) as origin:
        integrated = reconcile(origin, signer, state, workflow, integration)
    with host(state, **options) as origin:
        send = request(origin, signer)
        route, merge = integration["merge_route"], integration["merge"]
        raw = send("POST", route, merge, actor=8, raw=True)
        recorded = json.loads(raw)
        assert recorded["event_id"] == integrated
        assert recorded["approval_digest"] == merge["approval_digest"]
        assert recorded["proof"] == merge["proof"]
        receipt = workflow + "/attempts/1/integration-receipts/integrator/" + integration["integrator"] + "/record-merge"
        assert send("GET", receipt, actor=8, raw=True) == raw
        send("GET", receipt, actor=7, status=403)
        send("POST", route, {**merge, "idempotency_key": "duplicate-merge"}, actor=8, status=409)
        send("POST", route, {**merge, "proof": {**merge["proof"], "merge_commit": "e" * 40}},
             actor=8, status=409)
        assert all(item["id"] != task for item in send("GET", PROJECT + "/tasks/ready"))
        for old_route, body, actor, prior in (integration["approval"], integration["claim"]):
            assert send("POST", old_route, body, actor=actor, raw=True) == prior
        assert send("GET", WORKFLOW) == older
        send("POST", workflow + "/attempts/1/closeout", {
            "workflow_digest": DIGEST, "expected_revision": merge["expected_revision"],
            "integration_event_id": integrated, "merge_commit": merge["proof"]["merge_commit"],
            "grant_id": integration["integrator"], "idempotency_key": "no-implicit-closeout",
        }, actor=8, status=400)
    if default:
        with host(state, **default) as origin:
            send = request(origin, signer)
            send("POST", PROJECT + "/workflow/integration-authority", {
                "task": task, "grant": integration["maintainer"], "kind": "maintainer",
            }, status=404)
            send("POST", route, merge, actor=8, status=404)
            for old_route, body, actor, _ in (integration["approval"], integration["claim"]):
                send("POST", old_route, body, actor=actor, status=404)
            archived = send("GET", workflow)
            assert archived["workflow"]["state"] == BUILD + "closeout-ready"
            assert archived["receipts"][-1]["event_id"] == integrated
    check_schema(state, latest_schema_version())
    with closing(sqlite3.connect(project_db(state))) as conn:
        assert conn.execute("SELECT task_open FROM nodes WHERE id = ?", (task,)).fetchone() == (1,)
        assert conn.execute("SELECT count(*) FROM workflow_handoff_notifications WHERE event_id = ?",
                            (integrated,)).fetchone() == (1,)
        assert conn.execute("SELECT count(*) FROM workflow_working_integration_proofs WHERE task_id = ?",
                            (task,)).fetchone() == (1,)
        assert conn.execute("SELECT active_until = retired_at AND active_until < effective_expires_at "
                            "FROM workflow_working_lease_fences WHERE event_id = ?",
                            (merge["lease_event_id"],)).fetchone() == (1,)
    print(f"{host.__name__}: signed merge reconciliation and restart replay passed ({monotonic() - started:.2f}s)",
          flush=True)


def check_legacy_replay(host, root, predecessor, candidate, signer):
    state = root / f"{host.__name__}-legacy"
    task = "older-integration"
    with host(state, **predecessor, crash_on_exit=True) as origin:
        def send(*args, **kwargs):
            return legacy.signed(origin, signer, *args, **kwargs)

        legacy.bootstrap(send, digest=legacy.DIGEST, phase=False)
        patch = artifact(2)
        route, revision, *events = legacy.approved_attempt(send, task, patch)
        maintainer = legacy.designate(send, task, "maintainer", MAINTAINER)
        integrator = legacy.designate(send, task, "integrator", INTEGRATOR)
        _, approved = legacy.authorize(send, route, revision, events, patch, maintainer)
        _, lease = legacy.claim(send, route, revision, integrator, approved)
        sleep(max(0, approved["recorded_at"] // 1_000_000 + 1 - time() + 0.02))
        body = legacy.result_body(revision, integrator, approved, lease, {
            "merge_commit": "b" * 40, "merge_parent_count": 2, "first_parent": patch["base"],
            "second_parent": patch["head"], "target_tip": "c" * 40, "target_contains_merge": True,
            "merge_tree": "d" * 40, "reviewed_head_tree": "d" * 40,
        })
        endpoint = route + "/integrations"
        raw = send("POST", endpoint, body, actor=8, raw=True)
    check_schema(state, 65)
    with host(state, **candidate) as origin:
        send = request(origin, signer)
        assert send("POST", endpoint, body, actor=8, raw=True) == raw
        send("POST", endpoint, {**body, "proof": {**body["proof"], "merge_commit": "e" * 40}},
             actor=8, status=409)
        send("POST", endpoint, {**body, "idempotency_key": "duplicate-merge"}, actor=8, status=409)
    check_schema(state, latest_schema_version())
    with closing(sqlite3.connect(project_db(state))) as db:
        assert db.execute("SELECT count(*) FROM workflow_attempt_integration_receipts WHERE task_id = ?",
                          (task,)).fetchone() == (1,)
    print(f"{host.__name__}: exact older integration receipt deduplicated across the schema upgrade", flush=True)


def check_expiry(host, options, root, signer):
    state = root / f"{host.__name__}-expiry"
    with host(state, **options, crash_on_exit=True) as origin:
        send = request(origin, signer)
        case = prepare(send)
        integration = approve_and_claim(send, case, state, lease_seconds=2)
    check_schema(state, latest_schema_version())
    _, workflow, *_ = case
    route, merge = integration["merge_route"], integration["merge"]
    sleep(max(0, integration["expires_at"] / 1_000_000 - time() + 0.02))
    merge["proof"]["reported_merged_at"] = int(time())
    with host(state, **options) as origin:
        send = request(origin, signer)
        before = send("GET", workflow)
        send("POST", route, merge, actor=8, status=409)
        assert send("GET", workflow) == before
        assert "route" not in step(send, workflow, "integrate", 8)
        expiry = {key: merge[key] for key in ("workflow_digest", "expected_revision", "expected_sequence",
                                              "lease_generation", "lease_event_id")}
        expiry["expected_state"] = BUILD + "integrating"
        expiry_route = workflow + "/working-role-expiry"
        ended = send("POST", expiry_route, expiry, raw=True)
        assert json.loads(ended)["to_state"] == BUILD + "integrating-hold-unconfirmed"
        send("POST", route, merge, actor=8, status=409)
        assert send("POST", expiry_route, expiry, raw=True) == ended
        claim_route, claim, actor, raw = integration["claim"]
        assert send("POST", claim_route, claim, actor=actor, raw=True) == raw
    with closing(sqlite3.connect(project_db(state))) as db:
        assert db.execute("SELECT count(*) FROM workflow_working_integration_proofs").fetchone() == (0,)
    print(f"{host.__name__}: fresh-schema expired integration fenced; obsolete claim replayed", flush=True)


def check_baseline(host, options, root, signer):
    state = root / f"{host.__name__}-baseline"
    with host(state, **options) as origin:
        send = request(origin, signer)
        task, *_ = prepare(send)
        designate(send, task, "maintainer", MAINTAINER, status=409)
    check_schema(state, 65)
    print(f"{host.__name__}: schema 65 reached ready-to-push and rejected the exact signed designation (409)",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--predecessor-native-bin", type=Path)
    parser.add_argument("--predecessor-worker-config", type=Path)
    parser.add_argument("--default-native-bin", type=Path)
    parser.add_argument("--default-worker-config", type=Path)
    parser.add_argument("--unqualified-native-bin", type=Path)
    parser.add_argument("--unqualified-worker-config", type=Path)
    parser.add_argument("--expect-red", action="store_true")
    parser.add_argument("--signer", required=True, type=Path)
    args = parser.parse_args()
    if not (args.native_bin or args.worker_config):
        parser.error("supply at least one preview host")
    with TemporaryDirectory(prefix="staged-integration-") as temp:
        root = Path(temp)
        os.environ.update(CLOUDFLARE_CF_FETCH_ENABLED="false",
                          CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"),
                          WRANGLER_LOG_PATH=str(root / "wrangler.log"))
        for host, key, candidate, predecessor, default, unqualified in (
            (native, "executable", args.native_bin, args.predecessor_native_bin, args.default_native_bin,
             args.unqualified_native_bin),
            (worker, "config", args.worker_config, args.predecessor_worker_config, args.default_worker_config,
             args.unqualified_worker_config),
        ):
            if candidate and args.expect_red:
                check_baseline(host, {key: candidate}, root, args.signer)
            elif candidate:
                exercise(host, {key: candidate}, root, args.signer,
                         {key: predecessor} if predecessor else None, {key: default} if default else None,
                         {key: unqualified} if unqualified else None)
                if predecessor:
                    check_legacy_replay(host, root, {key: predecessor}, {key: candidate}, args.signer)
                check_expiry(host, {key: candidate}, root, args.signer)


if __name__ == "__main__":
    main()
