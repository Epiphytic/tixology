"""Verify signed unified search on SQLite and local workerd."""

import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter, sleep, time

from run import ROOT, native, suite_worker
from signing import OPERATOR, build_signer
from slot2_exact_claim import BUILDER, signed


PROJECT = "/projects/ak10-search"
TERM = "quartzfixture"


def run(host, state, signer, predecessor, profile):
    def call(method, route, body=None, *, actor=1, expect=200):
        return signed(origin, signer, method, PROJECT + route, body, actor=actor, expect=expect)

    def node(id, path, title, document=None):
        call("POST", "/nodes", {"id": id, "path": path, "title": title,
                                "document": document or {}}, expect=201)

    def grant(id, tree, branch):
        call("POST", "/grants", {"id": id, "parent_id": f"root-{tree}", "branch": branch,
                                 "recipient": BUILDER, "actions": ["read"]}, expect=201)

    def memory(id, *, tickets=None, component="domain", lifetime=None, body=None, suggestion=False):
        draft = {"body": body or f"{TERM} observed on the signed path", "confidence": "verification",
                 "evidence": ["test:sqlite-fixture"],
                 "scope": {"tickets": tickets or ["active"], "components": [component]}}
        if lifetime:
            draft["lifetime"] = lifetime
        return call("POST", f"/memory/{id}" + ("/suggest" if suggestion else ""), draft, expect=201)

    def search(*, actor=2, query=TERM, expect=200, **opts):
        return call("POST", "/search", {"query": query, "mode": "unified", **opts},
                    actor=actor, expect=expect)

    def seed():
        call("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
        node("spec", "/spec/public/", f"{TERM} specification", {"summary": "A signed contract"})
        node("active", "/task/public/active/", f"{TERM} active work")
        node("complete", "/task/public/complete/", "Completed work", {"description": f"{TERM} work done"})
        lease = call("POST", "/tasks/complete/claim", {"lease_seconds": 120})
        call("POST", "/tasks/complete/comment", {"comment": "Closedfixture completed comment"})
        call("POST", "/tasks/complete/complete", {"token": lease["token"]})
        call("POST", "/history", {"id": "closed-decision", "path": "/history/public/closed/",
                                 "title": "Closedfixture completed history", "kind": "adr",
                                 "commit": "b" * 40, "affected": ["complete"]}, expect=201)
        node("hidden", "/task/private/hidden/", f"{TERM} hidden tix")
        call("POST", "/history", {"id": "decision", "path": "/history/public/", "title": f"{TERM} decision",
                                  "kind": "adr", "commit": "a" * 40, "affected": ["active"]}, expect=201)
        call("POST", "/tasks/active/comment", {"comment": f"{TERM} ran the signed conformance check"})
        call("POST", "/tasks/hidden/comment", {"comment": f"{TERM} restricted check"})
        call("POST", "/tasks/active/comment", {"comment": "Heartbeat."})
        memory("finding")
        memory("restricted", tickets=["active", "hidden"])
        memory("suggestion", suggestion=True)
        memory("ended", lifetime={"kind": "ticket", "ticket": "active"})
        call("POST", "/memory/ended/retire", {"expected_sequence": 0})
        call("POST", "/memory-versions/cli", {"version": "1"})
        memory("obsolete", lifetime={"kind": "version", "track": "cli", "version": "1"})
        call("POST", "/memory-versions/cli", {"version": "2", "expected_version": "1"})
        grant("public-task", "task", "/task/public/")
        grant("public-spec", "spec", "/spec/public/")
        grant("public-history", "history", "/history/public/")

    if predecessor:
        with predecessor(state) as origin:
            seed()
            assert [hit["id"] for hit in call("POST", "/search", {"query": TERM}, actor=2)] == ["spec"]

    with host(state) as origin:
        if predecessor is None:
            seed()
        assert [hit["id"] for hit in call("POST", "/search", {"query": TERM}, actor=2)] == ["spec"]
        assert {hit["id"] for hit in call("POST", "/search", {"query": TERM, "include_history": True},
                                          actor=2)} == {"spec", "decision"}

        result = search()
        hits = result["hits"]
        assert result["total"] == len(hits) == 5 and result["next_offset"] is None, result
        by_kind = {kind: [hit for hit in hits if hit["kind"] == kind]
                   for kind in ("spec", "history", "ticket", "comment", "memory")}
        assert by_kind["spec"][0]["id"] == "spec"
        assert by_kind["history"][0]["id"] == "decision"
        assert by_kind["history"][0]["recorded_at"] > 0
        assert by_kind["history"][0]["evidence"] == ["a" * 40]
        assert [hit["id"] for hit in by_kind["ticket"]] == ["active"]
        complete, = search(completion="completed")["hits"]
        assert complete["id"] == "complete" and complete["status"] == "completed"
        assert search(completion="all")["total"] == 6
        assert search(query="closedfixture")["total"] == 0
        completed_evidence = search(query="closedfixture", completion="all", limit=1)
        assert completed_evidence["total"] == 2 and completed_evidence["next_offset"] == 1
        assert completed_evidence["hits"][0]["id"] == "closed-decision"
        assert search(query="closedfixture", completion="all", offset=1)["hits"][0]["ticket_id"] == "complete"
        assert by_kind["comment"][0]["ticket_id"] == "active"
        assert by_kind["comment"][0]["recorded_at"] > 0
        assert by_kind["comment"][0]["verification"] == "reported"
        assert by_kind["memory"][0]["id"] == "finding"
        assert by_kind["memory"][0]["evidence"] == ["test:sqlite-fixture"]
        assert by_kind["memory"][0]["verification"] == "verification"
        assert search(query="heartbeat")["total"] == 0
        assert search(scope={"path": "/task/private/"})["total"] == 0
        assert {hit["kind"] for hit in search(scope={"path": "/task/public/active/"})["hits"]} == {
            "ticket", "memory", "comment",
        }
        assert all(hit["kind"] != "memory" for hit in search(scope={"components": ["cli"]})["hits"])
        assert search(scope={"nonsense": "x"}, expect=400)
        assert search(actor=3)["total"] == 0

        # An inaccessible branch cannot change the public count, scores or page boundaries.
        node("another-hidden", "/task/private/another/", f"{TERM} {TERM} {TERM}")
        memory("another-restricted", tickets=["hidden"])
        assert search() == result
        pages = [search(limit=2, offset=offset) for offset in range(0, 8, 2)]
        assert [page["total"] for page in pages] == [5, 5, 5, 5]
        assert [page["next_offset"] for page in pages] == [2, 4, None, None]
        assert [hit for page in pages for hit in page["hits"]] == hits
        assert search(limit=0, expect=400)
        assert search(scope={"path": "/task/public"}, expect=400)

        call("POST", "/search/rebuild", {})
        assert search() == result
        call("POST", "/grants/public-task/revoke")
        assert search()["hits"] == [hit for hit in hits if hit["kind"] in ("spec", "history")]
        grant("public-task-again", "task", "/task/public/")

        call("PATCH", "/nodes/active", {"expected_version": 1, "title": "replacementword active work"})
        changed, = search(query="replacementword")["hits"]
        assert changed["id"] == "active" and changed["kind"] == "ticket"
        assert "active" not in [hit["id"] for hit in search()["hits"]]
        stale, = (hit for hit in search()["hits"] if hit["kind"] == "comment")
        assert stale["stale"] is True and stale["verification"] == "reported" and stale["version"] == 1
        call("POST", "/memory/after-upgrade", {"body": "replacementword current finding",
             "confidence": "observation", "scope": {"tickets": ["active"]}}, expect=201)
        assert {hit["kind"] for hit in search(query="replacementword")["hits"]} == {"ticket", "memory"}

        expiring = memory("expiring", body="expiryfixture", lifetime={"kind": "ttl", "seconds": 2})
        assert search(query="expiryfixture")["total"] == 1
        sleep(max(0, expiring["expires_at"] - time()))
        assert search(query="expiryfixture", limit=1, offset=0) == {
            "hits": [], "total": 0, "next_offset": None,
        }
        call("POST", "/search/rebuild", {})
        assert search(query="expiryfixture")["total"] == 0

        # Verify RDF ontology unified search and zero-leak node gating on both hosts.
        ttl = (
            "@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n"
            "@prefix tx: <urn:tixology:repo:> .\n"
            "tx:standbySupervisorFixture a tx:Capability ;\n"
            '    rdfs:label "Supervise role standby queues" ;\n'
            '    rdfs:comment "Coordinates standby workers and custody handoffs." ;\n'
            "    tx:implementedBy <https://github.com/Epiphytic/tixology/blob/main/"
            "integrations/agent-turn/scripts/role_standby.py> .\n"
            "tx:restrictedStandbyFixture a tx:Capability ;\n"
            '    rdfs:label "Restricted role standby capability" ;\n'
            "    tx:evidence <urn:tixology:node:ak10-search:hidden> ;\n"
            "    tx:implementedBy <https://github.com/Epiphytic/tixology/blob/main/"
            "integrations/agent-turn/scripts/role_standby.py> .\n"
        )
        call("POST", "/imports", {
            "destination": "/spec/public/", "source": "specification",
            "format": "turtle", "content": ttl,
        })
        rdf_result = search(query="role_standby.py", scope={"path": "/spec/public/"})
        assert rdf_result["total"] == 1, rdf_result
        cap = rdf_result["hits"][0]
        assert cap["kind"] == "capability" and cap["id"] == "urn:tixology:repo:standbySupervisorFixture"
        assert "integrations/agent-turn/scripts/role_standby.py" in cap["files"]

        if profile:
            profile_search(node, memory, search, profile)


def profile_search(node, memory, search, count):
    for idx in range(count):
        node(f"rank-node-{idx}", f"/task/public/rank-node-{idx}/", "rankfixture", {"summary": "profile"})
        memory(f"rank-memory-{idx}", body="rankfixture " + "sample content " * 100)
    for limit in (20, 100):
        start = perf_counter()
        for _ in range(5):
            result = search(query="rankfixture", limit=limit)
            assert result["total"] == 2 * count
            assert len(result["hits"]) == min(limit, result["total"])
        print(f"rank rows={2 * count} limit={limit} requests=5 mean_ms={(perf_counter() - start) * 200:.2f}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("native", "workerd"), required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--previous-native", type=Path)
    parser.add_argument("--previous-worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    parser.add_argument("--profile", type=int, default=0)
    args = parser.parse_args()
    open_worker = suite_worker()
    if args.host == "native":
        host = lambda state: native(state, executable=args.native)
        previous = (lambda state: native(state, executable=args.previous_native)) if args.previous_native else None
    else:
        host = lambda state: open_worker(state, config=args.worker_config)
        previous = (lambda state: open_worker(state, config=args.previous_worker_config)) if args.previous_worker_config else None
    with TemporaryDirectory(prefix="ak10-state-", dir=ROOT) as directory:
        run(host, Path(directory), args.signer or build_signer(), previous, args.profile)


if __name__ == "__main__":
    main()
