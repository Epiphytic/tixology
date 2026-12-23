"""Qualify signed retained-review disposition on disposable native and Worker hosts."""
import argparse
from contextlib import closing
import sqlite3
from tempfile import TemporaryDirectory

from rdf_revision_index import project_db
from run import native, suite_worker
from signing import OPERATOR, build_signer
from slot2_exact_claim import BUILDER, OTHER, SPLIT, signed


def exercise(host, signer):
    with TemporaryDirectory(prefix="tix-disposition-") as state, host(state) as origin:
        def call(method, route, body=None, **kwargs):
            return signed(origin, signer, method, "/projects/disposition" + route, body, **kwargs)

        call("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
        for id in ("retained", "replacement", "blocked", "stale", "held", "git-only", "git-blocked"):
            call("POST", "/nodes", {"id": id, "path": f"/task/{id}/", "title": id}, expect=201)
        for label, key, actions in (
            ("builder", BUILDER, ["read", "claim", "approve"]),
            ("reviewer", OTHER, ["read", "approve", "write"]),
            ("independent", SPLIT, ["read", "approve", "write"]),
        ):
            call("POST", "/grants", {"id": label, "parent_id": "root-task", "recipient": key,
                "branch": "/task/", "actions": actions, "delegable": False}, expect=201)

        replacement = call("POST", "/tasks/replacement/claim", {"lease_seconds": 120})
        call("POST", "/tasks/replacement/complete", {
            "token": replacement["token"], "revision": replacement["revision"],
        })
        held = call("POST", "/tasks/held/claim", {"lease_seconds": 120}, actor=2)
        call("POST", "/tasks/held/detached-review/hold", {
            **{key: held[key] for key in ("token", "claim_id", "generation", "revision")},
            "operation_id": "hold", "next_owner": OPERATOR, "evidence": "Deferred for review.",
        }, actor=2)
        resume = {"handoff_operation_id": "hold", "operation_id": "resume", "evidence": "Hold cleared."}
        call("POST", "/tasks/held/detached-review/resume", resume, actor=4, expect=403)
        resumed = call("POST", "/tasks/held/detached-review/resume", resume)
        assert resumed["state"] == "requeued"
        assert call("GET", "/tasks/held/detached-review/receipts/resume") == resumed

        for consumer in ("blocked", "stale"):
            call("POST", "/edges",
                 {"from_id": consumer, "to_id": "retained", "kind": "depends_on"}, expect=201)
        def accepted(ticket):
            route = f"/tasks/{ticket}/detached-review"
            lease = call("POST", f"/tasks/{ticket}/claim", {"lease_seconds": 120}, actor=2)
            call("POST", route + "/submit", {
                **{key: lease[key] for key in ("token", "claim_id", "generation", "revision")},
                "operation_id": "handoff", "artifact_head": "a" * 40, "evidence": "Original submission.",
            }, actor=2)
            target = {"handoff_operation_id": "handoff"}
            acquisition = call("POST", route + "/acquire",
                               target | {"operation_id": "acquire", "lease_seconds": 120}, actor=3)
            decision = call("POST", route + "/decision", target | {
                "operation_id": "decision", "review_generation": acquisition["review_generation"],
                "decision": "accepted", "evidence": "Reviewed original submission.",
            }, actor=3)
            return route, decision

        route, decision = accepted("retained")
        binding = {key: decision[key] for key in
                   ("handoff_operation_id", "revision", "generation", "review_generation", "artifact_head")}
        binding |= {
            "replacement_id": "replacement",
            "replacement_revision": replacement["revision"],
            "replacement_generation": replacement["generation"],
            "reason": "Replacement handles the requested behavior.",
            "evidence": ["Verified alternate implementation and its tests."],
        }
        approval = binding | {"operation_id": "approve", "coordinator": OPERATOR}
        commit = binding | {"operation_id": "retire", "authorization_operation_id": "approve"}
        call("POST", route + "/retire-authorization", approval, actor=2, expect=403)
        call("POST", route + "/retire", commit, expect=409)
        call("POST", "/tasks/blocked/claim", {"lease_seconds": 120}, expect=409)
        assert call("GET", "/tasks/blocked/status")["dependency_blocked"] is True
        call("POST", route + "/retire-authorization",
             approval | {"replacement_revision": replacement["revision"] + 1}, actor=4, expect=409)
        call("POST", route + "/retire-authorization", approval | {"extra": "not bound"}, actor=4, expect=400)
        authorized = call("POST", route + "/retire-authorization", approval, actor=4)
        assert call("POST", route + "/retire-authorization", approval, actor=4) == authorized
        assert call("GET", route + "/receipts/approve", actor=4) == authorized
        call("POST", route + "/retire", commit, actor=4, expect=403)
        call("POST", route + "/retire", commit | {"reason": "Changed evidence."}, expect=409)
        retired = call("POST", route + "/retire", commit)
        assert retired["state"] == "retired" and retired["merge_commit"] is None
        assert call("POST", route + "/retire", commit) == retired
        assert call("GET", route + "/receipts/retire") == retired
        assert call("GET", route + "/receipts/decision", actor=3) == decision
        assert call("GET", route)["state"] == "retired"
        assert call("GET", route)["disposition"]["replacement_id"] == "replacement"
        call("POST", route + "/closeout", {
            "handoff_operation_id": "handoff", "operation_id": "closeout",
            "artifact_head": binding["artifact_head"], "merge_commit": "c" * 40,
            "evidence": "The retained artifact itself was not integrated.",
        }, expect=409)
        assert call("GET", "/tasks/retained/resolution")["current"]["outcome"] == "superseded"
        assert call("GET", "/tasks/retained/revision/effective")["completion"] is None
        assert call("GET", "/tasks/retained/status")["status"] == "resolved"
        call("POST", "/tasks/retained/claim", {"lease_seconds": 120}, expect=409)
        assert call("POST", "/tasks/list", {"path": "/task/blocked/"})["items"][0]["status"] == "open"
        assert call("POST", "/tasks/list", {"blocker": "retained"})["items"] == []
        assert call("GET", "/tasks/blocked/status")["dependency_blocked"] is False
        call("POST", "/tasks/blocked/claim", {"lease_seconds": 120})
        assert call("GET", "/tasks/blocked/execution-brief")["payload"]["dependencies"] == []
        # The project database is disposable. Simulate loss of current completion
        # authority without manufacturing another signed completion.
        with closing(sqlite3.connect(project_db(state))) as db, db:
            assert db.execute("SELECT task_id FROM task_retained_review_satisfied").fetchall() == [("retained",)]
            db.execute("UPDATE task_state SET completed_at=NULL WHERE task_id='replacement'")
            assert db.execute("SELECT task_id FROM task_retained_review_satisfied").fetchall() == []
            assert db.execute("SELECT task_id FROM task_queue_dirty WHERE task_id='stale'").fetchone()
        assert call("POST", "/tasks/list", {"path": "/task/stale/"})["items"][0]["status"] == "blocked"
        assert any(item["id"] == "stale" for item in call("POST", "/tasks/list", {"blocker": "retained"})["items"])
        assert call("GET", "/tasks/stale/status")["dependency_blocked"] is True
        call("POST", "/tasks/stale/claim", {"lease_seconds": 120}, expect=409)
        assert call("POST", route + "/retire", commit) == retired
        git_route, git_decision = accepted("git-only")
        git_binding = {key: git_decision[key] for key in
                       ("handoff_operation_id", "revision", "generation", "review_generation", "artifact_head")}
        git_binding |= {
            "replacement_commit": "e" * 40, "replacement_tree": "d" * 40,
            "reason": "Different Git implementation shipped.", "evidence": ["Reviewed alternate commit and tree."],
        }
        git_approval = git_binding | {"operation_id": "approve-git", "coordinator": OPERATOR}
        git_retire = git_binding | {"operation_id": "retire-git", "authorization_operation_id": "approve-git"}
        partial = {key: value for key, value in git_approval.items() if key != "replacement_tree"}
        call("POST", git_route + "/retire-authorization", partial, actor=4, expect=400)
        # The original accepting reviewer may independently authorize retirement
        # when distinct from both the submitter and the named coordinator.
        git_receipt = call("POST", git_route + "/retire-authorization", git_approval, actor=3)
        assert call("GET", git_route + "/receipts/approve-git", actor=3) == git_receipt
        call("POST", git_route + "/retire", git_retire | {"replacement_tree": "f" * 40}, expect=409)
        retired_git = call("POST", git_route + "/retire", git_retire)
        assert retired_git["state"] == "retired" and retired_git["merge_commit"] is None
        assert call("GET", git_route + "/receipts/retire-git") == retired_git
        assert call("GET", "/tasks/git-only/revision/effective")["completion"] is None
        assert call("GET", "/tasks/git-only/resolution")["current"]["outcome"] == "obsolete"
        assert call("GET", git_route)["disposition"]["replacement_tree"] == git_binding["replacement_tree"]
        with closing(sqlite3.connect(project_db(state))) as db, db:
            assert db.execute("SELECT 1 FROM task_retained_review_satisfied WHERE task_id='git-only'").fetchall() == []
            db.execute("INSERT INTO edges(from_id,to_id,kind) VALUES ('git-blocked','git-only','depends_on')")
        call("POST", "/tasks/git-blocked/claim", {"lease_seconds": 120}, expect=409)
        print("Verified hold resume, exact retirement receipts and replacement dependency")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", action="store_true")
    args = parser.parse_args()
    exercise(native if args.native else suite_worker(), build_signer())
