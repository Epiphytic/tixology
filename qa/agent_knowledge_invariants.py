"""Check agent knowledge vectors through signed SQLite and workerd requests."""

import argparse
from collections import defaultdict
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time

from agent_knowledge_brief import REQUEST, verify, wire
from rdf_revision_index import project_db
from run import ROOT, native, suite_worker
from signing import OPERATOR, build_signer
from slot2_exact_claim import BUILDER, signed


PROJECT = "/projects/ak14-invariants"
MEMORY = {"body": "Fixture report", "confidence": "verification", "evidence": ["signed-proof"]}


def vectors():
    groups = defaultdict(dict)
    path = ROOT / "qa/fixtures/agent-knowledge-invariants.tsv"
    for line in path.read_text().splitlines():
        if not line.startswith("#"):
            kind, name, *fields = line.split("\t")
            assert name not in groups[kind]
            groups[kind][name] = fields
    return groups


def read_status(allowed):
    return 200 if allowed == "1" else 404


def brief_cases(call, rows):
    ticket = "assignment"
    task = f"/tasks/{ticket}"
    route = task + "/execution-brief"
    document = {"description": "Pinned assignment"}
    call("POST", "/nodes", {"id": ticket, "path": f"/task/model/{ticket}/",
                            "title": ticket, "document": document}, expect=201)
    fresh = call("POST", task + "/claim", REQUEST, actor=2)
    payload = verify(fresh["execution_brief"], project=PROJECT)
    assert payload["revision"] == fresh["revision"]
    assert payload["generation"] == fresh["generation"]
    assert payload["task"]["document"] == document
    new = {"description": "Proposed assignment"}
    proposed = call("PATCH", f"/nodes/{ticket}", {"revision": fresh["revision"], "document": new})
    revision = {"7": fresh["revision"], "8": proposed["pending_revision"]["revision"],
                "9": proposed["pending_revision"]["revision"] + 1}
    for pinned, pending, acknowledgement, expected in rows["assignment"].values():
        if acknowledgement != "-":
            call("POST", task + "/ack", {"revision": revision[acknowledgement], "token": fresh["token"]},
                 actor=2, expect=200 if expected == pending else 409)
        resumed = verify(call("GET", route, actor=2), project=PROJECT)
        assert resumed["generation"] == fresh["generation"]
        assert resumed["revision"] == resumed["input_revisions"]["pinned"] == revision[expected]
        assert resumed["task"]["document"] == (document if expected == pinned else new)
        if expected == pinned:
            assert resumed["pending_changes"][0]["revision"] == revision[pending]

    saved = call("GET", route, actor=2, expect=read_status(rows["resume"]["current-lease"][-1]))
    assert verify(saved, project=PROJECT)["revision"] == revision["8"]
    old_revision = rows["resume"]["stale-revision"]
    assert old_revision[-1] == "0"
    assert verify(saved, project=PROJECT)["revision"] != revision[old_revision[4]]
    assert rows["resume"]["invalid-digest"][-1] == "0"
    tampered = saved | {"sha256": "0" * 64}
    try:
        verify(tampered, project=PROJECT)
    except AssertionError:
        pass
    else:
        raise AssertionError("fixture accepted a mismatched execution brief digest")

    call("POST", "/grants/fixture-builder/revoke")
    assert call("GET", route, actor=2, expect=read_status(rows["resume"]["revoked-valid-digest"][-1])) == call(
        "GET", "/tasks/absent/execution-brief", actor=2, expect=404)
    assert verify(saved, project=PROJECT)["generation"] == fresh["generation"]


def policy_cases(call, rows):
    ticket = "policy"
    path = f"/task/model/{ticket}/"
    task = f"/tasks/{ticket}"
    call("POST", "/nodes", {"id": ticket, "path": path, "title": ticket}, expect=201)
    call("POST", task + "/claim", REQUEST)
    for name in ("suggestion-alone", "rule-wins", "conflict-stops"):
        ready, rule, suggestion, tier, selected = rows["policy"][name]
        if name == "suggestion-alone":
            call("POST", task + "/comment", {"comment": f"Next: later suggestion {suggestion}"})
            call("POST", "/memory/optional", MEMORY | {"body": "OPTIONAL-FIXTURE-MARKER",
                                                       "scope": {"tickets": [ticket]}}, expect=201)
        else:
            effect = "require" if name == "rule-wins" else "forbid"
            call("POST", f"/rules/{effect}/promote", {"expected_revision": 0,
                 "selector": {"ticket": ticket}, "requirements": [{"kind": "test",
                 "test": f"test-{rule}", "effect": effect}]}, expect=201)
        payload = verify(call("GET", task + "/execution-brief"), project=PROJECT)
        assert payload["policy"]["ready"] == (ready == "1")
        assert [entry["text"] for entry in payload["progress"]["suggested_next_actions"]] == [
            f"later suggestion {suggestion}"]
        if tier == "rule":
            requirement, = payload["policy"]["requirements"]
            assert (requirement["test"], requirement["effect"]) == (f"test-{selected}", "require")
        elif tier == "stop":
            conflict, = payload["policy"]["conflicts"]
            assert conflict["test"] == f"test-{rule}"
            assert payload["progress"]["next_action_source"] == "policy"
        else:
            assert tier == "information" and selected == suggestion and not payload["policy"]["requirements"]
        assert b"OPTIONAL-FIXTURE-MARKER" not in wire(payload)
    assert rows["delivery"]["no-optional-injection"][-1] == "0"
    assert call("GET", "/memory/optional")["body"] == "OPTIONAL-FIXTURE-MARKER"


def session_cases(call, rows):
    task = "/tasks/session"
    call("POST", "/nodes", {"id": "session", "path": "/task/model/session/", "title": "Session"}, expect=201)
    first = call("POST", task + "/claim", REQUEST, actor=2)
    memory = MEMORY | {"scope": {"tickets": ["session"]}, "lifetime": {
        "kind": "session", "ticket": "session", "generation": first["generation"]}}
    saved = call("POST", "/memory/session", memory, actor=2, expect=201)
    assert call("GET", "/memory/session", actor=2,
                expect=read_status(rows["memory"]["current-session"][-2])) == saved
    restarted = call("POST", task + "/force", REQUEST)
    assert restarted["generation"] != first["generation"]
    assert restarted["revision"] == first["revision"]
    call("GET", task + "/execution-brief", actor=2, expect=read_status(rows["resume"]["former-generation"][-1]))
    assert verify(call("GET", task + "/execution-brief"), project=PROJECT)["generation"] == restarted["generation"]
    assert call("GET", "/memory/session", actor=2,
                expect=read_status(rows["memory"]["replaced-session"][-2])) == call(
        "GET", "/memory/absent", actor=2, expect=404)


def at_second(second, read):
    sleep(max(0, second + 0.03 - time()))
    assert int(time()) == second, "signed observation missed the start of the requested clock second"
    result = read()
    assert int(time()) == second, "signed observation straddled two clock seconds"
    return result


def retention_cases(call, state, rows):
    missing = call("GET", "/memory/absent", expect=404)
    assert call("GET", "/memory/optional", actor=2,
                expect=read_status(rows["memory"]["unreadable"][-2])) == missing
    names = ("before-expiry", "exact-expiry", "in-grace", "collection-deadline")
    expiry, grace = map(int, rows["memory"]["exact-expiry"][4:6])
    call("POST", "/memory-retention", {"grace_seconds": grace})
    call("POST", "/nodes", {"id": "expiring-lease", "path": "/task/model/expiring-lease/",
                             "title": "Expiring lease"}, expect=201)
    # Align the model's small integers to the current Unix clock. Each read
    # must begin and end in its specified second, including at exact expiry.
    base = int(time()) + 5 - expiry
    resume = "/tasks/expiring-lease/execution-brief"
    lease = call("POST", "/tasks/expiring-lease/claim", REQUEST | {"lease_seconds": 3})
    _, _, _, _, _, _, lease_now, lease_deadline, allowed = rows["resume"]["lease-deadline"]
    memory = MEMORY | {"lifetime": {"kind": "absolute", "expires_at": base + expiry}}
    route = "/memory/boundary"
    saved = call("POST", route, memory, expect=201)
    assert saved["expires_at"] == base + expiry

    def stored():
        with closing(sqlite3.connect(project_db(state))) as db:
            return db.execute("""SELECT body, scope, evidence, expires_at, pruned_at
                                 FROM knowledge_memory WHERE id = 'boundary'""").fetchone()

    lease_boundary = lease["expires_at"] + int(lease_now) - int(lease_deadline)
    at_second(lease_boundary, lambda: call("GET", resume, expect=read_status(allowed)))
    for name in names:
        _, _, _, now, deadline, grace_period, readable, collectable = rows["memory"][name]
        assert (int(deadline), int(grace_period)) == (expiry, grace)
        result = at_second(base + int(now), lambda: call("GET", route, expect=read_status(readable)))
        assert result == (saved if readable == "1" else missing)
        if collectable == "0":
            assert stored()[0] == saved["body"] and stored()[3:] == (saved["expires_at"], None)
    timeout = monotonic() + 10
    while stored()[4] is None and monotonic() < timeout:
        sleep(0.05)
    body, scope, evidence, retained_expiry, pruned_at = stored()
    assert (body, scope, json.loads(evidence), retained_expiry) == ("", "{}", saved["evidence"], saved["expires_at"])
    assert pruned_at >= base + expiry + grace
    assert call("POST", route, MEMORY, expect=404) == missing


def ranking_case(call, rows):
    now, generation, offset, size, count, expected, *candidates = rows["ranking"]["filter-before-count-and-page"]
    query = {"mode": "unified", "query": "rankfixture", "offset": int(offset), "limit": int(size)}
    # Translate the abstract ordering to FTS fields. Hidden and expired matches
    # rank first on body + ID. Visible matches use body and ID, then ID alone.
    call("POST", "/nodes", {"id": "rank", "title": "Public", "path": "/task/model/rank/"}, expect=201)
    call("POST", "/nodes", {"id": "hidden", "title": "Private", "path": "/task/private/"}, expect=201)
    claim = call("POST", "/tasks/rank/claim", REQUEST, actor=2)
    boundary = int(time()) + 3
    for candidate in candidates:
        identifier, score, name = candidate.split(":")
        grant, record, active, observed, expiry, *_ = rows["memory"][name]
        scope = {"tickets": ["rank" if grant == "1" else "hidden"]}
        body = "rankfixture" if int(score) >= 20 else "Current report"
        draft = MEMORY | {"scope": scope, "body": body}
        if record != "-":
            assert record == active == generation
            draft["lifetime"] = {"kind": "session", "ticket": "rank", "generation": claim["generation"]}
        elif expiry != "-":
            # The visible record must not expire while the two signed reads run.
            draft["lifetime"] = {"kind": "absolute", "expires_at": boundary + 30 * (int(expiry) - int(observed))}
        call("POST", f"/memory/rankfixture-{identifier}", draft, actor=2 if record != "-" else 1, expect=201)
    sleep(max(0, boundary - time()))
    page = call("POST", "/search", query, actor=2)
    assert page["total"] == int(count), page
    assert int(now) == int(rows["memory"]["exact-expiry"][3])
    full = call("POST", "/search", query | {"offset": 0, "limit": 10}, actor=2)
    assert [hit["id"] for hit in full["hits"]] == ["rankfixture-3", "rankfixture-4"], full
    assert [hit["id"] for hit in page["hits"]] == [f"rankfixture-{expected}"], page


def exercise(origin, state, signer):
    def call(method, route, *args, **kwargs):
        return signed(origin, signer, method, PROJECT + route, *args, **kwargs)

    rows = vectors()
    started = monotonic()
    call("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    call("POST", "/grants", {"id": "fixture-builder", "parent_id": "root-task", "recipient": BUILDER,
                             "branch": "/task/model/", "actions": ["read", "claim", "write"]}, expect=201)
    session_cases(call, rows)
    ranking_case(call, rows)
    brief_cases(call, rows)  # Revokes the only builder grant.
    revoked = call("POST", "/search", {"mode": "unified", "query": "rankfixture"}, actor=2)
    assert revoked == {"hits": [], "total": 0, "next_offset": None}, revoked
    policy_cases(call, rows)
    retention_cases(call, state, rows)
    print(json.dumps({"signed_invariant_fixture_seconds": round(monotonic() - started, 3)}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("native", "workerd"), required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    args = parser.parse_args()
    signer = args.signer or build_signer()
    with TemporaryDirectory(prefix="ak14-state-", dir=ROOT) as directory:
        state = Path(directory)
        host = (native(state, executable=args.native) if args.host == "native"
                else suite_worker()(state, config=args.worker_config))
        with host as origin:
            exercise(origin, state, signer)


if __name__ == "__main__":
    main()
