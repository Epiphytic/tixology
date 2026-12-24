# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1"]
# ///
"""Publish disposable scoped CI logs and qualify signed receipt admission in workerd."""
from base64 import b64decode, b64encode
from contextlib import ExitStack, closing
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
import json
from hashlib import sha256
from urllib.request import Request, urlopen
from urllib.error import HTTPError
import os
import subprocess
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory
from time import perf_counter, sleep, time

from coincurve import PrivateKey
from run import ROOT, cargo_target, worker

sys.path.insert(0, str(ROOT / "crates/native/scripts"))
sys.path.insert(0, str(ROOT / "docs/checks"))
from signing import OPERATOR, authorize, build_signer
from ticket_ci_hosts import ci_claim, npub
from workflow_rework_profile import signed

from vectors import canonical, seal


def artifact_fixture_database(root, artifact):
    for database in root.rglob("*.sqlite*"):
        if database.suffix not in (".sqlite", ".sqlite3"):
            continue
        with closing(sqlite3.connect(database)) as db:
            if db.execute("SELECT 1 FROM sqlite_schema WHERE name='build_evidence'").fetchone():
                if db.execute("SELECT 1 FROM build_evidence WHERE id=?", (artifact,)).fetchone():
                    return database
    raise AssertionError(f"fixture artifact database missing: {artifact}")


def backdate_artifact_fixture(root, artifact):
    database = artifact_fixture_database(root, artifact)
    with closing(sqlite3.connect(database)) as db, db:
        assert db.execute("UPDATE build_evidence SET retain_until=0 WHERE id=?", (artifact,)).rowcount == 1


def exercise(origin, signer, assignment_signer, restart, archive_count=None, state_root=None):
    project = "ci-fixture"
    listener_key = PrivateKey.from_int(2)
    listener = listener_key.public_key_xonly.format().hex()

    def send(method, path, body=None, **options):
        return signed(origin, signer, method, f"/projects/{project}{path}", body, **options)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    send("POST", "/nodes", {"id": "ticket", "path": "/task/ticket/", "title": "Receipt test"}, expect=201)
    lease = send("POST", "/tasks/ticket/claim", {"lease_seconds": 120})
    policy = "c" * 64
    devcontainer = {"repository": "example/image", "commit": "d" * 40, "platform": "fixture", "version": "1"}
    image = "sha256:" + "e" * 64
    execution = {"devcontainer": devcontainer, "image": image, "error_tail_limit": 10, "approval": "9" * 64}
    check = {"check_id": "check", "version": "1", "kind": "command", "argv": ["fixture"]}
    plan = {
        "repository": "example/code", "head": "a" * 40, "tree": "b" * 40, "policy_sha256": policy,
        "execution_sha256": "d" * 64, "execution": execution, "checks": [check],
    }
    approved = send("POST", "/ci/plans", plan)
    request_route = "/tasks/ticket/ci/requests"
    if os.environ.get("TIX_EVENT_TEST_CLI"):
        from event_fixture import replay
        admitted = replay(origin, plan, approved["plan_sha256"])
    request = send("POST", request_route, {
        "revision": 1, "plan_sha256": approved["plan_sha256"], "check_ids": ["check"],
    })
    if os.environ.get("TIX_EVENT_TEST_CLI"):
        assert admitted == request["request_id"]
        assert send("GET", request_route)["requests"] == [request]
    detail = request_route + "/" + request["request_id"]
    evidence_enabled = bool(os.environ.get("TIX_CI_BUILD_EVIDENCE"))
    long_retention = bool(os.environ.get("TIX_CI_EVIDENCE_LONG"))
    retention = 30*86400 if long_retention else 18 if evidence_enabled else 600
    evidence_files = {}
    evidence_logs = {}

    def proof(route, statement, actor=2):
        payload = canonical(statement).decode()
        return {"predicate": payload, "proof": authorize(
            signer, origin, "PUT", f"/projects/{project}{route}", payload.encode(), f"{actor:064x}")}

    def raw(method, route, body=None, actor=2, status=200):
        url = f"/projects/{project}{route}"
        header = authorize(signer, origin, method, url, body, f"{actor:064x}")
        req = Request(origin + url, body, {"Authorization": header, "Content-Type":"application/octet-stream"},
                      method=method)
        try:
            response = urlopen(req, timeout=10)
        except HTTPError as exc:
            response = exc
        with response:
            payload = response.read()
            assert response.status == status, (method, route, response.status, payload[:200])
            return payload

    def statement(kind, id, run, attempt, digest, size):
        iri = f"urn:tixology:artifact:{(origin + '/projects/' + project).encode().hex()}:{id}"
        return {
            "kind":kind, "project":project, "run_id":run, "attempt":attempt,
            "revision":request["revision"], "head":request["head"], "tree":request["tree"],
            "artifact_iri":iri, "sha256":digest, "size":size,
        }
    send("POST", "/ci/listeners", {
        "id": "fixture-listener", "principal": listener, "npub": npub(listener),
        "issuer_principal": OPERATOR, "issuer_npub": npub(OPERATOR), "audience": "fixture-host",
        "capacity": 1, "generation": 1, "archive_retention_seconds": retention, "lease_seconds": 18 if evidence_enabled and not long_retention else 60,
        "bindings": [{"project": project, "policy_sha256": policy, "check": "check",
                      "platform": "fixture", "image": image}],
    })

    shadow = {}

    def receipt(complete, chunks, failed=False):
        nonlocal origin
        offer = send("POST", "/ci/ready", {"listener": "fixture-listener", "generation": 1}, actor=2)
        assignment = offer["assignment"]
        run = assignment["run"]
        send("POST", "/ci/claim", ci_claim(assignment, assignment_signer, listener), actor=2)
        send("POST", "/ci/update", {"run_id": run, "state": "running", "generation": 1}, actor=2)
        if evidence_enabled and complete and not failed:
            file_id = "f" + run[:31]
            route = f"/ci/runs/{run}/evidence/{file_id}"
            data = b"RIFF ab\nAVI comparison handoff"
            digest = sha256(data).hexdigest()
            predicate = statement("provenance", file_id, run, offer["attempt"], digest, len(data))
            send("PUT", route, proof(route, {**predicate, "head": "0" * 40}), actor=2, expect=409)
            send("PUT", route, proof(route, predicate, actor=1), actor=2, expect=403)
            send("PUT", route, proof(route, predicate), actor=3, expect=403)
            published = send("PUT", route, proof(route, predicate), actor=2, expect=201)
            assert published["retain_until"] - published["published_at"] == 90 * 86400
            send("GET", route, actor=2, expect=404)
            upload_route = "/artifact-uploads/" + file_id
            manifest = {"size":len(data),"sha256":digest,"media_type":"application/octet-stream",
                        "provenance":"synthetic fixture","retention_policy":"evidence"}
            send("POST", upload_route, manifest, actor=3, expect=403)
            send("POST", upload_route, {**manifest, "sha256":"0"*64}, actor=2, expect=409)
            send("POST", upload_route, manifest, actor=2)
            raw("PUT", upload_route + "/chunks/0", data, actor=2)
            send("POST", upload_route + "/finalize", {}, actor=2)
            assert send("GET", route, actor=2)["predicate"] == predicate
            read_path = f"/artifacts/{file_id}/chunks/0"
            assert raw("GET", read_path) == data
            raw("GET", read_path, actor=3, status=404)
            grant = f"/ci/runs/{run}/evidence-readers/reviewer"
            reviewer = PrivateKey.from_int(3).public_key_xonly.format().hex()
            reader = {"principal":reviewer, "expires_at":int(time())+600}
            send("PUT", grant, reader, actor=2, expect=404)
            assert send("PUT", grant, reader, expect=201) == send("PUT", grant, reader)
            assert raw("GET", read_path, actor=3) == data
            blocked_id = "e" + run[:31]
            blocked_route = f"/ci/runs/{run}/evidence/{blocked_id}"
            blocked_upload = "/artifact-uploads/" + blocked_id
            blocked = b"GIF89a unsupported fixture"
            blocked_digest = sha256(blocked).hexdigest()
            blocked_predicate = statement("upload", blocked_id, run, offer["attempt"],
                                          blocked_digest, len(blocked))
            send("PUT", blocked_route, proof(blocked_route, blocked_predicate), actor=2, expect=201)
            send("POST", blocked_upload, {**manifest, "size":len(blocked),
                 "sha256":blocked_digest,"media_type":"application/octet-stream"}, actor=2)
            raw("PUT", blocked_upload + "/chunks/0", blocked, actor=2)
            send("POST", blocked_upload + "/finalize", {}, actor=2, expect=400)
            send("GET", blocked_route, actor=2, expect=404)
            send("DELETE", blocked_upload, actor=2)
            evidence_files[run] = (route, read_path, data, grant)
        def upload(action, actor=2, expect=200):
            return send("POST", "/ci/log", {"run_id": run, "generation": 1, **action}, actor=actor, expect=expect)

        first = {"action": "append", "position": 0, "stream": "stdout", "data": b64encode(b"ordinary test output\n" * 243).decode()}
        upload(first, actor=3, expect=403)
        upload({**first, "generation": 2}, expect=409)
        upload({**first, "run_id": "f" * 64}, expect=403)
        upload({**first, "position": 1}, expect=409)
        assert upload(first) == {"next_position": 1}
        if not complete:
            origin = restart()
        assert upload(first) == {"next_position": 1}
        upload({**first, "stream": "tool"}, expect=409)
        for index in range(1, chunks):
            assert upload({**first, "position": index}) == {"next_position": index + 1}
        tail = {"action": "append", "position": chunks, "stream": "stderr", "data": b64encode(b"error fixture tail\n").decode()}
        upload(tail)
        finish = {"action": "finish", "chunks": chunks + 1, "complete": complete}
        archive = upload(finish)
        assert archive == upload(finish)
        upload({**finish, "complete": not complete}, expect=409)
        upload(tail, expect=409)
        digest = archive["archive"]["sha256"]
        name = archive["archive"]["manifest"]
        assert archive["error_tail"] == ["error fixture tail"]
        assert archive["truncated"] is False

        def utc(seconds):
            return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        outcome = "failed" if failed else "passed" if complete else "infrastructure_error"
        predicate = {key: value for key, value in request.items() if key not in ("checks", "state", "version")}
        predicate.update(
            request_sha256=assignment["request_sha256"], check=check, run_id=run, attempt=offer["attempt"],
            listener=npub(listener), generation=1, container="fixture", image=image, devcontainer=devcontainer,
            started_at=utc(assignment["issued_at"] // 1000), stopped_at=utc(int(time())),
            exit_code=int(failed), signal=None, result_code=outcome, error_tail=["error fixture tail"],
            truncated=False, summary="Fixture check", review=None,
            archive={"manifest": name, "sha256": digest, "complete": complete},
        )

        def submission(value, signer_key=listener_key, key_version=1):
            statement = {"_type": "https://in-toto.io/Statement/v1",
                         "predicateType": "https://tixology.org/check/v1",
                         "subject": [{"name": value["archive"]["manifest"], "digest": {"sha256": value["archive"]["sha256"]}}],
                         "predicate": value}
            return {"run_id": run, "archive_key_version": key_version,
                    "envelope": canonical(seal(statement, signer_key)).decode()}

        exact = submission(predicate)
        send("POST", "/ci/receipts", exact, actor=3, expect=403)
        send("POST", "/ci/receipts", submission(predicate, PrivateKey.from_int(1)), actor=2, expect=400)
        send("POST", "/ci/receipts", submission({**predicate, "generation": 2}), actor=2, expect=400)
        send("POST", "/ci/receipts", submission(predicate, key_version=2), actor=2, expect=503)
        send("POST", "/ci/receipts", submission({**predicate, "error_tail": ["invented"]}), actor=2, expect=400)
        missing = {**predicate, "archive": {**predicate["archive"], "manifest": "v1/" + "a" * 64}}
        send("POST", "/ci/receipts", submission(missing), actor=2, expect=503)
        assert send("GET", detail + "/dispatch")["state"] != "passed"
        start = perf_counter()
        expected = send("POST", "/ci/receipts", exact, actor=2)
        ms = (perf_counter() - start) * 1000
        assert expected == {"run_id": run, "outcome": outcome}
        if os.environ.get("TIX_SHADOW_TEST_CLI"):
            from shadow_fixture import report_check
            shadow[run] = (origin, request, assignment, offer["attempt"], listener,
                           image, devcontainer, int(time() * 1000))
            report_check(*shadow[run], outcome if complete else None)
        assert send("POST", "/ci/receipts", exact, actor=2) == expected
        send("POST", "/ci/receipts", submission({**predicate, "summary": "conflict"}), actor=2, expect=409)
        run_list = send("GET", detail + "/runs?limit=1")
        assert len(run_list["runs"]) == 1
        assert "envelope" not in run_list["runs"][0]
        log_path = detail + "/runs/" + run + "/logs"
        for path in (detail + "/runs", detail + "/runs/" + run, log_path):
            send("GET", path, actor=3, expect=404)
        logs = send("GET", log_path + "?limit=1")
        assert logs["chunks"][0]["position"] == 0
        assert logs["chunks"][0]["stream"] == "stdout"
        assert logs["next_cursor"] == 1
        assert logs["complete"] is complete
        assert b"ordinary test output" in b64decode(logs["chunks"][0]["data"])
        last = send("GET", log_path + f"?after={chunks}&limit=1")
        assert last["next_cursor"] is None
        assert b64decode(last["chunks"][0]["data"]) == b"error fixture tail\n"
        send("GET", log_path + "?limit=5", expect=400)
        assert send("GET", detail + "/runs/" + run)["archive_sha256"] == digest
        assert (send("GET", detail + "/dispatch")["state"] == "passed") == (outcome == "passed")
        if evidence_enabled:
            id = run[:32]
            route = f"/ci/runs/{run}/evidence/{id}"
            predicate = statement("ci_log",id,run,offer["attempt"],digest,
                len(b64decode(first["data"])) * chunks + len(b64decode(tail["data"])))
            invalid_id = "0" + id[1:] if id[0] != "0" else "1" + id[1:]
            invalid_route = f"/ci/runs/{run}/evidence/{invalid_id}"
            substitution = statement("ci_log",invalid_id,run,offer["attempt"],"f"*64,predicate["size"])
            send("PUT", invalid_route, proof(invalid_route,substitution), actor=2, expect=409)
            send("PUT", invalid_route, proof(invalid_route,{**substitution,"run_id":"f"*64}), actor=2, expect=409)
            item = proof(route,predicate)
            count = archive_count() if archive_count else None
            if archive_count:
                assert count > 0, "fixture has no archived log objects"
            published = send("PUT", route, item, actor=2, expect=201)
            assert send("PUT", route, item, actor=2) == published
            assert published["effective_deadline"] >= assignment["issued_at"] // 1000 + retention
            assert send("GET", route)["predicate"] == predicate
            assert send("GET", route)["logs"] == log_path
            if archive_count:
                assert archive_count() == count, "log publication copied archive objects"
            send("GET", route, actor=3, expect=404)
            send("PUT", route, proof(route,{**predicate,"sha256":"f"*64}), actor=2, expect=409)
            pin = route + "/pins/release"
            claim = {"artifact_iri":predicate["artifact_iri"],"sha256":digest,
                     "expires_at":int(time())+(31 if long_retention else 8)*86400}
            send("PUT", pin, {**claim,"sha256":"f"*64}, expect=409)
            assert send("PUT", pin, claim, expect=201) == send("PUT", pin, claim)
            assert send("GET", route)["effective_deadline"] == claim["expires_at"]
            send("DELETE", pin, actor=3, expect=404)
            send("DELETE", pin)
            assert send("GET", route)["effective_deadline"] == published["retain_until"]
            evidence_logs[run] = (route,predicate,published["retain_until"])
            if complete and not failed:
                alias = f"/artifacts/{id}"
                assert send("GET", alias)["iri"] == predicate["artifact_iri"]
                assert send("POST", alias + "/link", {}) == {"iri":predicate["artifact_iri"]}
                send("GET", alias, actor=4, expect=404)
                send("POST", "/nodes", {"id":"alias-check","path":"/task/alias-check/","title":"Alias test"}, expect=201)
                alias_link = "/nodes/alias-check/artifact-links/evidence"
                link_intent = {"source_project":project,"artifact":id,"relation":"references"}
                reader = PrivateKey.from_int(4).public_key_xonly.format().hex()
                send("POST", "/grants", {"id":"alias-destination","parent_id":"root-task","recipient":reader,
                     "branch":"/task/alias-check/","actions":["read","write"]}, expect=201)
                send("PUT", alias_link, link_intent, actor=4, expect=404)
                send("PUT", alias_link, link_intent, expect=201)
                send("GET", alias_link, actor=4, expect=404)
                send("POST", "/grants", {"id":"alias-source-reader","parent_id":"root-task","recipient":reader,
                     "branch":"/task/ticket/","actions":["read"]}, expect=201)
                assert send("GET", alias_link, actor=4)["artifact"]["sha256"] == digest
                send("PUT", alias_link + "-second", link_intent, actor=4, expect=(403,404))
                send("POST", "/grants/alias-source-reader/revoke", {})
                send("GET", alias_link, actor=4, expect=404)
                evidence_logs[run] = (*evidence_logs[run], alias, alias_link)

        print(f"{outcome}: {chunks + 1} chunks, {chunks * 243 * len(b'ordinary test output' + bytes([10])) + 19} bytes, admission {ms:.1f} ms")
        return run

    receipt(False, 1)
    failed_run = receipt(True, 1, failed=True)
    completion = {"token": lease["token"]}
    send("POST", "/tasks/ticket/complete", completion, expect=409)
    wait = {"listener": "fixture-listener", "generation": 1}
    assert send("POST", "/ci/ready", wait, actor=2)["assignment"] is None
    rerun = {"run_id": failed_run}
    send("POST", detail + "/reruns", rerun, actor=2, expect=(403, 404))
    approval = send("POST", detail + "/reruns", rerun)
    assert send("POST", detail + "/reruns", rerun) == approval
    passed_run = receipt(True, 64)
    if shadow:
        from shadow_fixture import report_check
        report_check(*shadow[failed_run], None)
    last_log = detail + "/runs/" + passed_run + "/logs"
    after = 0
    paged = []
    while True:
        page = send("GET", detail + f"/runs?limit=1&after={after}")
        paged.extend(row["run_id"] for row in page["runs"])
        after = page["next_cursor"]
        if after is None:
            break
    assert len(paged) == 3 and len(set(paged)) == 3 and paged[-1] == passed_run
    send("POST", detail + "/reruns", rerun, expect=409)
    send("POST", "/tasks/ticket/complete", completion)
    if os.environ.get("TIX_EVENT_TEST_CLI"):
        from tix_event import Superseded
        try:
            replay(origin, plan, approved["plan_sha256"])
        except Superseded:
            print("Closed-ticket replay refused", flush=True)
        else:
            raise AssertionError("closed ticket admitted replay")
    if shadow:
        report_check(*shadow[passed_run], None)
    if evidence_enabled:
        file_route, read_path, data, grant = evidence_files[passed_run]
        assert send("GET", file_route, actor=3)["predicate"]["kind"] == "provenance"
        source_holds = bool(os.environ.get("TIX_CI_SOURCE_HOLDS"))
        if source_holds:
            destination = "/projects/evidence-destination"
            signed(origin, signer, "POST", destination + "/bootstrap", {"recipient":OPERATOR}, expect=201)
            signed(origin, signer, "POST", destination + "/nodes",
                   {"id":"links","path":"/task/links/","title":"Cross-project evidence"}, expect=201)
            send("POST", "/nodes", {"id":"local-links","path":"/task/local-links/","title":"Local evidence"}, expect=201)
            artifact = read_path.split("/")[2]
            link = {"source_project": project, "artifact":artifact, "relation":"references"}
            local_link = "/nodes/local-links/artifact-links/same"
            cross_link = destination + "/nodes/links/artifact-links/remote"
            send("PUT", local_link, link, expect=201)
            signed(origin, signer, "PUT", cross_link, link, expect=201)
        started = perf_counter()
        if not long_retention:
            sleep(retention + 1)
        origin = restart(artifact) if source_holds else restart()
        route, expected, deadline, alias, alias_link = evidence_logs[passed_run]
        assert send("GET", route)["predicate"] == expected
        assert send("GET", route)["effective_deadline"] == deadline
        assert send("GET", last_log + "?limit=1")["chunks"]
        assert send("GET", alias)["sha256"] == expected["sha256"]
        assert send("GET", alias_link)["artifact"]["logs"] == last_log
        send("GET", last_log, actor=3, expect=404)
        assert raw("GET", read_path, actor=3) == data
        if source_holds:
            # Let the due alarm/host cleanup pass while both reservations exist.
            sleep(3)
            assert raw("GET", read_path, actor=3) == data
            assert signed(origin, signer, "GET", cross_link)["artifact"]["id"] == artifact
            signed(origin, signer, "DELETE", cross_link)
            sleep(3)
            assert raw("GET", read_path, actor=3) == data
            assert send("GET", local_link)["artifact"]["id"] == artifact
            send("DELETE", local_link)
            until = perf_counter() + 10
            database = artifact_fixture_database(state_root, artifact)
            with closing(sqlite3.connect(database)) as db:
                while True:
                    active = db.execute(
                        "SELECT count(*) FROM artifact_source_holds WHERE artifact=? AND state!='released'",
                        (artifact,)
                    ).fetchone()[0]
                    if active == 0:
                        break
                    assert perf_counter() < until, active
                    sleep(.2)
                state = db.execute(
                    "SELECT state, cleanup_at FROM workspace_uploads WHERE id=?", (artifact,)
                ).fetchone()
                assert state == ("published", None), state
                stored = db.execute(
                    "SELECT count(*) FROM workspace_upload_chunks c JOIN workspace_uploads u "
                    "ON u.generation=c.generation WHERE u.id=? AND c.stored=1",
                    (artifact,)
                ).fetchone()[0]
                assert stored > 0
            preview = send("GET", f"/artifact-retention/{artifact}")
            assert preview["eligible_at"] is None and "unverified_inventory" in preview["blockers"]
            assert "source_hold" not in preview["blockers"]
            print("HAC17: evidence source holds", flush=True)
            raw("GET", read_path, actor=3, status=404)
        send("DELETE", grant)
        raw("GET", read_path, actor=3, status=404)
        print(f"Evidence: retained across deadline and restart in {perf_counter()-started:.2f}s",flush=True)

    if os.environ.get("TIX_EVENT_TEST_CLI"):
        from event_fixture import stale, supersede
        def utc(seconds):
            return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        def make_receipt_body(req_obj, offer_obj, outcome_val, archive_info):
            a_obj = offer_obj["assignment"]
            pred = {k: v for k, v in req_obj.items() if k not in ("checks", "state", "version")}
            pred.update(
                request_sha256=a_obj["request_sha256"], check=check, run_id=a_obj["run"],
                attempt=offer_obj["attempt"], listener=npub(listener), generation=1,
                container="fixture", image=image, devcontainer=devcontainer,
                started_at=utc(a_obj["issued_at"] // 1000), stopped_at=utc(int(time())),
                exit_code=0 if outcome_val == "passed" else 1, signal=None, result_code=outcome_val,
                error_tail=["error fixture tail"], truncated=False, summary="Fixture check",
                review=None, archive=archive_info,
            )
            stmt = {"_type": "https://in-toto.io/Statement/v1",
                    "predicateType": "https://tixology.org/check/v1",
                    "subject": [{"name": archive_info["manifest"], "digest": {"sha256": archive_info["sha256"]}}],
                    "predicate": pred}
            return {"run_id": a_obj["run"], "archive_key_version": 1,
                    "envelope": canonical(seal(stmt, listener_key)).decode()}

        def complete_passing_run(req_obj, detail_path):
            o = send("POST", "/ci/ready", wait, actor=2)
            assert o["request"] == req_obj
            a = o["assignment"]
            r = a["run"]
            send("POST", "/ci/claim", ci_claim(a, assignment_signer, listener), actor=2)
            send("POST", "/ci/update", {"run_id": r, "generation": 1, "state": "running"}, actor=2)
            send("POST", "/ci/log", {"run_id": r, "generation": 1, "action": "append", "position": 0,
                                     "stream": "stderr", "data": b64encode(b"error fixture tail\n").decode()}, actor=2)
            arch = send("POST", "/ci/log", {"run_id": r, "generation": 1, "action": "finish",
                                            "chunks": 1, "complete": True}, actor=2)
            body = make_receipt_body(req_obj, o, "passed", arch["archive"])
            assert send("POST", "/ci/receipts", body, actor=2) == {"run_id": r, "outcome": "passed"}
            assert send("GET", detail_path + "/dispatch")["state"] == "passed"
            return r

        # Legacy cancel-stale coverage on an active request.
        send("POST", "/nodes", {"id": "moved", "path": "/task/moved/", "title": "Moved PR"}, expect=201)
        moved = send("POST", "/tasks/moved/ci/requests", {
            "revision": 1, "plan_sha256": approved["plan_sha256"], "check_ids": ["check"],
        })
        offer = send("POST", "/ci/ready", {"listener": "fixture-listener", "generation": 1}, actor=2)
        assert offer["request"] == moved
        assignment = offer["assignment"]
        send("POST", "/ci/claim", ci_claim(assignment, assignment_signer, listener), actor=2)
        token = {"run_id": assignment["run"], "generation": 1}
        send("POST", "/ci/update", dict(token, state="running"), actor=2)
        # Even a ticket writer cannot exercise the operator's cancellation or supersession endpoint.
        send("POST", "/grants", {
            "id": "moved-writer", "parent_id": "root-task",
            "recipient": PrivateKey.from_int(4).public_key_xonly.format().hex(),
            "branch": "/task/moved/", "actions": ["read", "write"], "delegable": False,
        }, expect=201)
        path = f"/tasks/moved/ci/requests/{moved['request_id']}/attempts/{assignment['run']}"
        assert send("GET", path, actor=4)["state"] == "running"
        send("POST", path, {"generation": 1, "state": "cancelled"}, actor=4, expect=403)
        send("POST", f"/tasks/moved/ci/requests/{moved['request_id']}/supersede", {}, actor=4, expect=403)
        assert send("GET", path)["state"] == "running"
        stale(origin, plan, moved, assignment["run"])
        send("POST", "/ci/update", dict(token, state="cancelled"), actor=2)

        # Queued request: supersede blocks stale offer claim, ready, manual attempts, and resubmit.
        send("POST", "/nodes", {"id": "queued", "path": "/task/queued/", "title": "Queued PR"}, expect=201)
        queued = send("POST", "/tasks/queued/ci/requests", {
            "revision": 1, "plan_sha256": approved["plan_sha256"], "check_ids": ["check"],
        })
        offer = send("POST", "/ci/ready", wait, actor=2)
        assert offer["request"] == queued
        supersede(origin, plan, queued, [])
        assert send("POST", "/ci/ready", wait, actor=2)["assignment"] is None
        send("POST", "/ci/claim", ci_claim(offer["assignment"], assignment_signer, listener),
             actor=2, expect=409)
        send("POST", f"/tasks/queued/ci/requests/{queued['request_id']}/attempts",
             {"run_id": "manual-1", "check_id": "check", "attempt": 1}, expect=409)
        send("POST", "/tasks/queued/ci/requests", {
            "revision": 1, "plan_sha256": approved["plan_sha256"], "check_ids": ["check"],
            "operation_key": "queued-resubmit-key",
        }, expect=409)

        # Active request: supersede cancels run, blocks late log/receipt/rerun, and real driver frees slot.
        send("POST", "/nodes", {"id": "active", "path": "/task/active/", "title": "Active PR"}, expect=201)
        send("POST", "/grants", {
            "id": "active-read", "parent_id": "root-task", "recipient": listener,
            "branch": "/task/active/", "actions": ["read"], "delegable": False,
        }, expect=201)
        active = send("POST", "/tasks/active/ci/requests", {
            "revision": 1, "plan_sha256": approved["plan_sha256"], "check_ids": ["check"],
        })
        offer = send("POST", "/ci/ready", wait, actor=2)
        assert offer["request"] == active
        assignment = offer["assignment"]
        run = assignment["run"]
        send("POST", "/ci/claim", ci_claim(assignment, assignment_signer, listener), actor=2)
        send("POST", "/ci/update", {"run_id": run, "generation": 1, "state": "running"}, actor=2)
        send("POST", "/ci/log", {"run_id": run, "generation": 1, "action": "append", "position": 0,
                                 "stream": "stderr", "data": b64encode(b"error fixture tail\n").decode()}, actor=2)
        supersede(origin, plan, active, [run])
        active_detail = f"/tasks/active/ci/requests/{active['request_id']}"
        active_status = send("GET", active_detail + "/dispatch")
        assert active_status["state"] == "superseded"
        assert type(active_status["superseded_at"]) is int and active_status["superseded_at"] > 0
        assert active_status["checks"][0]["state"] == "cancelled"
        send("POST", "/ci/log", {"run_id": run, "generation": 1, "action": "append", "position": 1,
                                 "stream": "stdout", "data": b64encode(b"late\n").decode()}, actor=2, expect=409)
        fake_archive = {"manifest": "v1/" + "0" * 64, "sha256": "0" * 64, "complete": True}
        send("POST", "/ci/receipts", make_receipt_body(active, offer, "passed", fake_archive), actor=2, expect=409)
        send("POST", active_detail + "/reruns", {"run_id": run}, expect=409)
        send("POST", "/nodes", {"id": "slot-check", "path": "/task/slot-check/", "title": "Slot check"}, expect=201)
        slot_check = send("POST", "/tasks/slot-check/ci/requests", {
            "revision": 1, "plan_sha256": approved["plan_sha256"], "check_ids": ["check"],
        })
        assert send("POST", "/ci/ready", wait, actor=2)["assignment"] is None
        sys.path.insert(0, str(ROOT / ".devcontainer/tix-ci"))
        import driver
        class FixtureHost(driver.Host):
            def request(self, method, route, body=None):
                return send(method, route, body, actor=2)
        fixture_host = FixtureHost({"listener": "fixture-listener", "generation": 1,
                                    "actor": npub(listener), "audience": "fixture-host", "project": project})
        assert fixture_host.terminal(assignment, active) is True
        assert send("POST", "/ci/ready", wait, actor=2)["request"] == slot_check
        supersede(origin, plan, slot_check, [])
        assert send("POST", "/ci/ready", wait, actor=2)["assignment"] is None

        # Timed-out attempt: supersede prevents automatic retry.
        send("POST", "/nodes", {"id": "retry-stop", "path": "/task/retry-stop/", "title": "Retry stop"}, expect=201)
        retry_req = send("POST", "/tasks/retry-stop/ci/requests", {
            "revision": 1, "plan_sha256": approved["plan_sha256"], "check_ids": ["check"],
        })
        offer = send("POST", "/ci/ready", wait, actor=2)
        assert offer["request"] == retry_req
        assignment = offer["assignment"]
        send("POST", "/ci/claim", ci_claim(assignment, assignment_signer, listener), actor=2)
        send("POST", "/ci/update", {"run_id": assignment["run"], "generation": 1, "state": "running"}, actor=2)
        send("POST", "/ci/update", {"run_id": assignment["run"], "generation": 1, "state": "timeout"}, actor=2)
        supersede(origin, plan, retry_req, [])
        assert send("POST", "/ci/ready", wait, actor=2)["assignment"] is None

        # Passed-then-superseded blocks completion; replays work with same and fresh event and after newer request.
        send("POST", "/nodes", {"id": "gate", "path": "/task/gate/", "title": "Gate"}, expect=201)
        gate_lease = send("POST", "/tasks/gate/claim", {"lease_seconds": 120})
        req1 = send("POST", "/tasks/gate/ci/requests", {
            "revision": 1, "plan_sha256": approved["plan_sha256"], "check_ids": ["check"],
        })
        complete_passing_run(req1, f"/tasks/gate/ci/requests/{req1['request_id']}")
        plan2 = {**plan, "head": "1" * 40}
        approved2 = send("POST", "/ci/plans", plan2)
        req2 = send("POST", "/tasks/gate/ci/requests", {
            "revision": 1, "plan_sha256": approved2["plan_sha256"], "check_ids": ["check"],
        })
        complete_passing_run(req2, f"/tasks/gate/ci/requests/{req2['request_id']}")
        req2_path = f"/projects/{project}/tasks/gate/ci/requests/{req2['request_id']}/supersede"
        raw_empty = b"{}"
        same_auth = authorize(signer, origin, "POST", req2_path, raw_empty, f"{1:064x}")
        def send_captured():
            req = Request(origin + req2_path, raw_empty,
                          {"Authorization": same_auth, "Content-Type": "application/json"}, method="POST")
            with urlopen(req, timeout=10) as resp:
                assert resp.status == 200, resp.status
                return json.loads(resp.read())
        first_sup = send_captured()
        assert type(first_sup["superseded_at"]) is int and first_sup["superseded_at"] > 0
        assert send_captured() == first_sup
        assert send("POST", f"/tasks/gate/ci/requests/{req2['request_id']}/supersede", {}) == first_sup
        send("POST", "/tasks/gate/complete", {"token": gate_lease["token"]}, expect=409)
        plan3 = {**plan, "head": "2" * 40}
        approved3 = send("POST", "/ci/plans", plan3)
        req3 = send("POST", "/tasks/gate/ci/requests", {
            "revision": 1, "plan_sha256": approved3["plan_sha256"], "check_ids": ["check"],
        })
        assert send_captured() == first_sup
        assert send("POST", f"/tasks/gate/ci/requests/{req2['request_id']}/supersede", {}) == first_sup
        send("POST", f"/tasks/gate/ci/requests/{req1['request_id']}/supersede", {}, expect=409)
        supersede(origin, plan3, req3, [])

        # Close -> supersede -> reopen -> restart preserves tombstone.
        send("POST", "/nodes", {"id": "reopen", "path": "/task/reopen/", "title": "Reopen"}, expect=201)
        req_reopen = send("POST", "/tasks/reopen/ci/requests", {
            "revision": 1, "plan_sha256": approved["plan_sha256"], "check_ids": ["check"],
        })
        reopen_detail = f"/tasks/reopen/ci/requests/{req_reopen['request_id']}"
        resolved = send("POST", "/tasks/reopen/resolve", {
            "expected_version": 1, "expected_resolution": None, "outcome": "obsolete",
            "target": None, "reason": "close before supersede", "evidence": ["fixture"],
            "token": None, "revision": None,
        })
        closed_status = send("GET", reopen_detail + "/dispatch")
        assert closed_status["state"] == "superseded" and "superseded_at" not in closed_status
        supersede(origin, plan, req_reopen, [])
        reopen_ts = send("GET", reopen_detail + "/dispatch")["superseded_at"]
        assert type(reopen_ts) is int and reopen_ts > 0
        send("POST", "/tasks/reopen/resolve", {
            "expected_version": 1, "expected_resolution": resolved["current"]["event_id"],
            "outcome": "reopened", "target": None, "reason": "reopen after supersede",
            "evidence": ["fixture"], "token": None, "revision": None,
        })
        reopened_status = send("GET", reopen_detail + "/dispatch")
        assert reopened_status["state"] == "superseded" and reopened_status["superseded_at"] == reopen_ts
        assert send("POST", "/ci/ready", wait, actor=2)["assignment"] is None
        origin = restart()
        after_restart = send("GET", reopen_detail + "/dispatch")
        assert after_restart["state"] == "superseded" and after_restart["superseded_at"] == reopen_ts
        assert send("POST", "/ci/ready", wait, actor=2)["assignment"] is None
        print("Supersession lifecycle verified across queued/active/slot/retry/gate/reopen/restart", flush=True)

    send("POST", "/nodes", {"id": "review-ticket", "path": "/task/review-ticket/", "title": "Review fixture"},
         expect=201)
    request_route = "/tasks/review-ticket/ci/requests"

    review = {
        "check_id": "review", "version": "1", "kind": "pr_review", "pr": 7, "base": "f" * 40,
        "diff_sha256": "1" * 64, "prompt_sha256": "2" * 64,
        "author": npub(OPERATOR), "reviewer": npub(listener), "harness": "claude-code",
        "model": "claude-opus-5-6", "harness_version": "2.1.356",
    }
    plan = {
        "repository": "example/code", "head": "a" * 40, "tree": "b" * 40, "policy_sha256": policy,
        "execution_sha256": "d" * 64, "execution": execution, "checks": [review],
    }
    mapping = {"review": {"author": "github/100", "reviewer": "github/200"}}
    send("POST", "/ci/plans", {**plan, "review_accounts": {"review": {
        "author": "github/100", "reviewer": "GITHUB/100",
    }}}, expect=400)
    send("POST", "/ci/plans", {**plan, "review_accounts": mapping, "checks": [
        {**review, "author": review["author"][:-1] + "q"},
    ]}, expect=400)
    for actor, name in [(2, "fixture-listener"), (3, "other-reviewer")]:
        key = PrivateKey.from_int(actor).public_key_xonly.format().hex()
        send("POST", "/ci/listeners", {
            "id": name, "principal": key, "npub": npub(key),
            "issuer_principal": OPERATOR, "issuer_npub": npub(OPERATOR), "audience": "fixture-host",
            "capacity": 1, "generation": 2, "archive_retention_seconds": retention, "lease_seconds": 60,
            "bindings": [{"project": project, "policy_sha256": policy, "check": "review",
                          "platform": "fixture", "image": image}],
        })
    for mapped in (False, True):
        approved = send("POST", "/ci/plans", {**plan, **({"review_accounts": mapping} if mapped else {})})
        new_request = send("POST", request_route, {
            "revision": 1, "plan_sha256": approved["plan_sha256"], "check_ids": ["review"],
        })
        assert send("POST", "/ci/ready", {"listener": "other-reviewer", "generation": 2}, actor=3)["assignment"] is None
        ready = send("POST", "/ci/ready", {"listener": "fixture-listener", "generation": 2}, actor=2)
        if mapped:
            assert ready["assignment"]["actor"] == npub(listener)
            assert ready["request"] == new_request
        else:
            assert ready["assignment"] is None


    return project, last_log


def driver_check(origin, signer, assignment_signer):
    import ci_driver_fixture
    def send(method,path,body=None,**options):
        return signed(origin,signer,method,"/projects/ci-fixture"+path,body,**options)
    send("POST","/bootstrap",{"recipient":OPERATOR},expect=201)
    ci_driver_fixture.exercise(send,assignment_signer)


def sqlite_check(signer, assignment_signer, executable=None):
    from run import native
    with TemporaryDirectory() as state, TemporaryDirectory() as archive:
        config = {"TIXOLOGY_LOCAL_CI_ARCHIVE_DIR":str(Path(archive).resolve())}
        with ExitStack() as stack:
            def restart(artifact=None):
                stack.close()
                if artifact is not None:
                    backdate_artifact_fixture(Path(state), artifact)
                return stack.enter_context(native(Path(state),executable=executable,environment=config))
            project, log = exercise(restart(), signer, assignment_signer, restart,
                archive_count=lambda: len(list(Path(archive).glob("ci-log-*"))), state_root=Path(state))
        route = f"/projects/{project}{log}"
        with native(Path(state),executable=executable,environment={}) as origin:
            signed(origin,signer,"GET",route,expect=503)
            signed(origin,signer,"GET",route,actor=3,expect=404)
            signed(origin,signer,"GET",route.removesuffix("/logs"))
        with native(Path(state),executable=executable,environment=config) as origin:
            assert signed(origin,signer,"GET",route)["complete"]
        total = 0
        for folder in (state,archive):
            for path in Path(folder).rglob("*"):
                if path.is_file():
                    raw = path.read_bytes()
                    assert b"ordinary test output" not in raw
                    if folder == archive:
                        total += len(raw)
        assert total
        corrupted = 0
        for path in Path(archive).glob("ci-log-*"):
            raw = path.read_bytes()
            if not raw:
                # Aborted scoped uploads leave empty conditional-write fences.
                continue
            path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
            corrupted += 1
        assert corrupted
        with native(Path(state),executable=executable,environment=config) as origin:
            signed(origin,signer,"GET",route,expect=503)
            signed(origin,signer,"GET",route,actor=3,expect=404)
            signed(origin,signer,"GET",route.removesuffix("/logs"))
        print(f"SQLite archive files: {total} bytes",flush=True)
        if os.environ.get("TIX_CI_TEST_RECEIPT"):
            with TemporaryDirectory() as fresh, native(Path(fresh),executable=executable,environment=config) as origin:
                driver_check(origin,signer,assignment_signer)


def main():
    signer = build_signer()
    manifest = ROOT / "qa/Cargo.toml"
    subprocess.run(["cargo", "build", "--locked", "--manifest-path", manifest, "--example",
                    "ci_assignment_sign"], check=True)
    assignment_signer = cargo_target(manifest) / "debug/examples/ci_assignment_sign"
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--sqlite", action="store_true")
    parser.add_argument("--native", type=Path)
    args = parser.parse_args()
    if args.sqlite:
        sqlite_check(signer, assignment_signer, args.native)
        return
    if args.native:
        parser.error("--native requires --sqlite")
    directory = ROOT / "crates/worker"
    subprocess.run(["worker-build", "--release", "--locked", "--out-dir", "build/ci-receipts",
                    "--features", "storage-probe"], cwd=directory, check=True)
    print("HAC17: storage-probe Worker variant", flush=True)
    config = (directory / "wrangler.toml").read_text().replace(
        '[build]\ncommand = "worker-build --release --locked"\n', "",
    ).replace('main = "build/worker/shim.mjs"', 'main = "build/ci-receipts/worker/shim.mjs"')
    config += '\n[[r2_buckets]]\nbinding = "TIXOLOGY_TICKET_ARCHIVE"\nbucket_name = "ci-receipts-fixture"\n'
    config += '\n[vars]\nTIXOLOGY_ARCHIVE_ACTIVE_KEY_VERSION = "1"\n'
    config += f'TIXOLOGY_ARCHIVE_ENCRYPTION_KEY_1 = "{bytes([31] * 32).hex()}"\n'
    config += f'TIXOLOGY_ARCHIVE_NAMING_KEY_1 = "{bytes([51] * 32).hex()}"\n'
    with NamedTemporaryFile(mode="w", suffix=".toml", dir=directory) as settings, TemporaryDirectory() as state:
        settings.write(config)
        settings.flush()
        with ExitStack() as stack:
            def restart(artifact=None):
                stack.close()
                if artifact is not None:
                    backdate_artifact_fixture(Path(state), artifact)
                return stack.enter_context(worker(Path(state), config=Path(settings.name)))
            def count_r2_objects():
                return sum(path.is_file() for path in Path(state).glob("**/r2/**/blobs/*"))
            project, log = exercise(restart(), signer, assignment_signer, restart,
                                    archive_count=count_r2_objects if os.environ.get("TIX_CI_BUILD_EVIDENCE") else None,
                                    state_root=Path(state))
        if os.environ.get("TIX_CI_TEST_RECEIPT"):
            with TemporaryDirectory() as fresh, worker(Path(fresh), config=Path(settings.name)) as origin:
                driver_check(origin,signer,assignment_signer)
        settings.seek(0)
        settings.truncate()
        settings.write(config.split("[vars]", 1)[0])
        settings.flush()
        with worker(Path(state), config=Path(settings.name)) as origin:
            route = f"/projects/{project}{log}"
            signed(origin, signer, "GET", route, expect=503)
            signed(origin, signer, "GET", route, actor=3, expect=404)
            signed(origin, signer, "GET", route.removesuffix("/logs"))


if __name__ == "__main__":
    main()
