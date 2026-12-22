"""Verify signed memory records on SQLite and local workerd."""

import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import perf_counter, sleep, time

from rdf_revision_index import latest_schema_version, project_db, schema_version
from run import ROOT, native, suite_worker
from signing import OPERATOR, build_signer
from slot2_exact_claim import BUILDER, OTHER, SPLIT, signed


PROJECT = "/projects/ak08-memory"
NEIGHBOR = "/projects/ak08-neighbor"
FIXTURE = json.loads((ROOT / "qa/fixtures/execution-brief-v1.json").read_text())["memory"]
DAY = 86_400


def check_persisted_memory(state):
    databases = set(state.rglob("*.sqlite")) | set(state.rglob("*.sqlite3"))
    assert databases, "no persisted memory database to inspect"
    # A final SQLite checkpoint can unlink a WAL after discovery. Inspect
    # the logs first so the database scan also covers checkpointed pages.
    for path in [*state.rglob("*-wal"), *databases]:
        try:
            data = path.read_bytes()
        except FileNotFoundError:
            if path.name.endswith("-wal") and path.with_name(path.name[:-4]) in databases:
                continue
            raise
        for name in ("header", "key", "link", "token", "raw", "scope"):
            assert f"fixture-{name}-sentinel".encode() not in data, (path, name)


def run(host, state, signer, predecessor=None):
    def send(method, route, body=None, *, actor=1, expect=200, project=PROJECT):
        return signed(origin, signer, method, project + route, body, actor=actor, expect=expect)

    def grant(grant_id, actor, branch, actions):
        send("POST", "/grants", {"id": grant_id, "parent_id": "root-task", "recipient": actor,
                                "branch": branch, "actions": actions}, expect=201)

    def legacy():
        send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
        import_request = {"destination": "/task/output/imported/", "source": "memory-fixture", "format": "beads",
                          "content": json.dumps({"id": "legacy", "title": "Imported issue", "status": "open"})}
        send("POST", "/imports", import_request)
        ready = send("GET", "/tasks/ready")
        imported, = (node["id"] for node in ready if node["title"] == "Imported issue")
        for label in ("output", "followup"):
            send("POST", "/phases", {"id": label, "path": f"/task/{label}/"}, expect=201)
        send("POST", f"/tasks/{imported}/comment", {"comment": "Legacy observation"})
        send("POST", "/history", {"id": "legacy-history", "path": "/history/legacy/", "title": "Legacy record",
                                 "kind": "adr", "commit": "a" * 40, "affected": [imported]}, expect=201)
        send("POST", "/nodes", {"id": "followup-ticket", "path": "/task/followup/work/", "title": "Follow up"}, expect=201)
        grant("output-author", BUILDER, "/task/output/", ["read", "write", "suggest", "approve"])
        grant("output-suggester", OTHER, "/task/output/", ["read", "suggest"])
        grant("output-reader", SPLIT, "/task/output/", ["read"])
        return imported

    def create(id, body, *, actor=1, expect=201, suggestion=False):
        return send("POST", f"/memory/{id}" + ("/suggest" if suggestion else ""), body, actor=actor, expect=expect)

    previous_schema = None
    if predecessor:
        with predecessor(state) as origin:
            imported = legacy()
            send("GET", "/memory/m1", expect=404)
        with closing(sqlite3.connect(project_db(state))) as db:
            previous_schema = schema_version(db)
            assert previous_schema in (108, 109)

    with host(state) as origin:
        if not predecessor:
            imported = legacy()
        assert send("GET", "/nodes/" + imported)["title"] == "Imported issue"
        assert send("GET", "/history/legacy-history")["title"] == "Legacy record"
        assert "Legacy observation" in json.dumps(send("GET", f"/tasks/{imported}/turns"))
        missing = send("GET", "/memory/m1", expect=404)
        assert send("GET", "/memory/legacy-history", expect=404) == missing

        draft = {key: FIXTURE[key] for key in ("body", "confidence", "evidence")}
        draft["scope"] = FIXTURE["scope"] | {
            "project": PROJECT.rsplit("/", 1)[-1], "tickets": [imported], "phases": ["output"],
        }
        signed_record = create("m1", draft, actor=2)
        assert signed_record == draft | {"id": "m1", "format": "memory-v1", "author": BUILDER,
                                        "created_at": signed_record["created_at"], "disposition": "published",
                                        "lifetime": FIXTURE["lifetime"],
                                        "expires_at": signed_record["created_at"] + 30 * DAY,
                                        "criticality": "medium", "published_at": signed_record["created_at"],
                                        "meaningful_revision": 1, "meaningful_at": signed_record["created_at"],
                                        "new_for": None, "new_until": None, "new": False,
                                        "origin_session": None, "revision_session": None,
                                        "last_change_session": None}
        assert send("GET", "/memory/m1", actor=4) == signed_record
        create("m1", draft, actor=2, expect=409)
        create("unauthorized", draft, actor=4, expect=403)
        create("suggest-only", draft, actor=3, expect=403)
        create("read-only", draft, actor=4, expect=403, suggestion=True)

        permanent = draft | {"lifetime": {"kind": "permanent"}}
        create("denied-permanent", permanent, actor=2, expect=403)
        create("denied-permanent-suggest", permanent, actor=2, suggestion=True, expect=403)
        retained = create("retained", permanent)
        assert retained["lifetime"] == {"kind": "permanent"} and retained["expires_at"] is None
        permanent_proposal = create("permanent-proposal", permanent, suggestion=True)
        send("POST", "/memory/permanent-proposal/suggest/approve", {}, actor=2, expect=403)
        assert send("GET", "/memory/permanent-proposal/suggest", actor=2) == permanent_proposal
        assert send("GET", "/memory/permanent-proposal", actor=2, expect=404) == missing

        multi = draft | {"confidence": "verification", "scope": draft["scope"] | {
            "tickets": [imported, "followup-ticket"], "phases": ["output", "followup"],
            "projects": [NEIGHBOR.rsplit("/", 1)[-1], "another-project"],
            "capabilities": ["urn:capability:output", "urn:capability:format"],
            "components": ["cli", "domain"], "files": ["src/out.rs", "crates/cli/src/main.rs"],
            "symbols": [{"file": "src/out.rs", "name": "output::render"},
                        {"file": "crates/cli/src/main.rs", "name": "cli::run"}],
            "tests": ["checks newline", "signed memory"], "platforms": ["macOS", "Linux"],
            "versions": ["0.1.0", "0.2.0"],
        }, "lifetime": {"kind": "ttl", "seconds": DAY}, "evidence": ["run-8", "run-9"]}
        assert create("wrong-owner", draft | {"scope": draft["scope"] | {"project": "other"}}, expect=400)
        assert create("too-broad", multi, actor=2, expect=404) == missing
        record = create("multi", multi)
        assert record["scope"] == multi["scope"] and record["confidence"] == "verification"
        assert record["evidence"] == ["run-8", "run-9"]
        assert record["expires_at"] == record["created_at"] + DAY
        assert send("GET", "/memory/multi", actor=2, expect=404) == missing
        assert send("GET", "/memory/multi", actor=4, expect=404) == missing
        assert create("multi", draft, actor=2, expect=404) == missing
        assert create("multi", draft, actor=2, expect=404, suggestion=True) == missing
        send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201, project=NEIGHBOR)
        assert send("GET", "/memory/multi", expect=404, project=NEIGHBOR) == missing
        send("POST", "/memory/multi", {"body": "Second project", "confidence": "observation"},
             expect=201, project=NEIGHBOR)
        assert send("GET", "/memory/multi", project=NEIGHBOR)["body"] == "Second project"
        assert send("GET", "/memory/multi") == record

        hypothesis = draft | {"confidence": "hypothesis"}
        proposed = create("proposal", hypothesis, actor=3, suggestion=True)
        assert proposed["disposition"] == "suggested" and proposed["author"] == OTHER
        assert send("GET", "/memory/proposal", expect=404) == missing
        assert send("GET", "/memory/proposal/suggest", actor=4, expect=404) == missing
        assert send("GET", "/memory/proposal/suggest", actor=3) == proposed
        assert send("GET", "/memory/proposal/suggest", actor=2) == proposed
        grant("output-other-suggester", SPLIT, "/task/output/", ["suggest"])
        assert create("proposal", hypothesis | {"body": "Replacement attempt"}, actor=4,
                      expect=404, suggestion=True) == missing
        assert send("GET", "/memory/proposal/suggest", actor=2) == proposed
        create("proposal", hypothesis, actor=3, expect=409, suggestion=True)
        send("POST", "/memory/proposal/suggest/approve", {}, actor=3, expect=403)
        accepted = send("POST", "/memory/proposal/suggest/approve", {}, actor=2)
        assert accepted["confidence"] == "hypothesis" and accepted["disposition"] == "published"
        assert accepted["review"]["actor"] == BUILDER and accepted["expires_at"] == proposed["expires_at"]
        assert send("GET", "/memory/proposal", actor=4) == accepted
        send("POST", "/memory/proposal/suggest/reject", {}, actor=2, expect=409)
        create("own-proposal", hypothesis, actor=2, suggestion=True)
        send("POST", "/memory/own-proposal/suggest/approve", {}, actor=2, expect=403)
        rejected = send("POST", "/memory/own-proposal/suggest/reject", {}, actor=1)
        assert rejected["disposition"] == "rejected"
        assert send("GET", "/memory/own-proposal", expect=404) == missing

        create("root-record", {"body": "Project scope", "confidence": "observation"}, actor=2, expect=404)
        create("root-record", {"body": "Project scope", "confidence": "observation"})
        assert send("GET", "/memory/root-record", actor=2, expect=404) == missing

        secret_fields = draft | {
            "body": "Keep this line\nAuthorization: Bearer fixture-header-sentinel\n"
                    "-----BEGIN PRIVATE KEY-----\nfixture-key-sentinel\n-----END PRIVATE KEY-----\n"
                    "Nonsensitive followup",
            "evidence": ["run-8", "https://user:fixture-link-sentinel@example.test/8", "token=fixture-token-sentinel"],
        }
        redacted = create("redacted", secret_fields, actor=2)
        assert redacted["body"] == "Keep this line\n[REDACTED]\n[REDACTED]\nNonsensitive followup"
        assert redacted["evidence"] == ["run-8", "[REDACTED]", "[REDACTED]"]
        assert send("GET", "/memory/redacted", actor=4) == redacted
        for invalid in (
            draft | {"lease_token": "fixture-raw-sentinel"},
            draft | {"scope": draft["scope"] | {"components": ["api_key=fixture-scope-sentinel"]}},
            draft | {"scope": draft["scope"] | {"files": ["../output.rs"]}},
            draft | {"scope": draft["scope"] | {"symbols": [{"file": "/out.rs", "name": "foo"}]}},
            draft | {"lifetime": {"kind": "ttl", "seconds": 0}},
            draft | {"lifetime": {"kind": "ttl", "seconds": 366 * DAY}},
            draft | {"lifetime": {"kind": "permanent", "seconds": DAY}},
            draft | {"author": OPERATOR},
            draft | {"confidence": "verification", "evidence": []},
            draft | {"scope": draft["scope"] | {"platforms": [str(i) for i in range(65)]}},
        ):
            assert "sentinel" not in json.dumps(create("invalid", invalid, expect=400))
        create("oversize", draft | {"body": "é" * 8300}, expect=413)
        assert send("GET", "/memory/invalid", expect=404) == missing
        absolute_deadline = int(time()) + DAY
        absolute = create("absolute", draft | {"lifetime": {"kind": "absolute", "expires_at": absolute_deadline}})
        assert absolute["expires_at"] == absolute_deadline
        assert send("GET", "/memory/absolute", actor=4) == absolute
        short = create("short", draft | {"lifetime": {"kind": "ttl", "seconds": 1}})

        other_anchors = [f"limit-{i}" for i in range(15)]
        for id in other_anchors:
            send("POST", "/nodes", {"id": id, "path": f"/task/output/{id}/", "title": id}, expect=201)
        maximal = draft | {"body": "x" * 8192, "evidence": [f"run-{i}" for i in range(32)],
                           "scope": {"tickets": [imported, *other_anchors],
                                     "platforms": [f"platform-{i}" for i in range(48)]}}
        create("too-many-anchors", maximal | {"scope": {"tickets": [imported, *other_anchors, "followup-ticket"]}},
               expect=400)
        samples = []
        for index in range(24):
            payload = draft if index < 12 else maximal
            started = perf_counter()
            id = f"profile-{index}"
            create(id, payload, actor=2)
            saved_at = perf_counter()
            send("GET", f"/memory/{id}", actor=4)
            samples.append((saved_at - started, perf_counter() - saved_at))

        for label, group in (("representative", samples[:12]), ("limits", samples[12:])):
            print(json.dumps({"workload": label, "records": len(group),
                              "mean_signed_write_ms": round(1000 * sum(x[0] for x in group) / len(group), 2),
                              "mean_signed_read_ms": round(1000 * sum(x[1] for x in group) / len(group), 2)}))

    sleep(max(0, short["expires_at"] - time()))
    with host(state) as origin:
        assert send("GET", "/memory/m1", actor=4) == signed_record
        assert send("GET", "/memory/retained") == retained
        assert send("GET", "/memory/short", expect=404) == missing
        assert create("short", draft, expect=404) == missing
        assert send("GET", "/memory/short", expect=404) == missing
        send("POST", "/grants/output-reader/revoke")
        assert send("GET", "/memory/m1", actor=4, expect=404) == missing

    check_persisted_memory(state)
    with closing(sqlite3.connect(project_db(state))) as db:
        assert schema_version(db) == latest_schema_version()
    print(json.dumps({"schema": latest_schema_version(), "upgraded_from": previous_schema}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("native", "workerd"), required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--previous-native", type=Path)
    parser.add_argument("--previous-worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    args = parser.parse_args()
    open_worker = suite_worker()
    if args.host == "native":
        host = lambda state: native(state, executable=args.native)
        previous = (lambda state: native(state, executable=args.previous_native)) if args.previous_native else None
    else:
        host = lambda state: open_worker(state, config=args.worker_config)
        previous = (lambda state: open_worker(state, config=args.previous_worker_config)) if args.previous_worker_config else None
    with TemporaryDirectory(prefix="ak08-state-", dir=ROOT) as directory:
        run(host, Path(directory), args.signer or build_signer(), previous)


if __name__ == "__main__":
    main()
