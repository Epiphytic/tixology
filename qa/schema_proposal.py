"""Check signed staged proposal approvals across restarts and schema changes."""
from contextlib import closing
from functools import partial
import sqlite3
import subprocess

from schema_enforce import ACT, BRANCH, ROUTE, manifest, project_db, run, signed_post, validate
from schema_stage_enforce import setup


def reviewer(post, signer, i):
    key = f"{i:064x}"
    recipient = subprocess.check_output(
        [signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": key}, text=True,
    ).strip()
    post("/grants", {"parent_id": "root-spec", "id": f"user{i}", "recipient": recipient,
                     "branch": BRANCH, "actions": ["read", "suggest", "write", "approve"],
                     "delegable": False}, 201)
    return partial(post, secret=key)


def submit(user, source, content):
    stage = user(ROUTE, {"destination": BRANCH, "source": source, "expected_version": 0,
                         "manifest": manifest([content]), "mode": "proposal"})["id"]
    path = f"{ROUTE}/{stage}"
    user(path + "/parts/0", content)
    validate(user, path + "/commit")
    return "/proposals/" + user(path + "/commit", {})["result"]["proposal"]


def exercise(host, state, signer):
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        pin = setup(post)

        user = reviewer(post, signer, 2)
        hidden = reviewer(post, signer, 3)

        data = b"".join(f"<urn:s{i}> <urn:p> <urn:o> .\n".encode() for i in range(65))
        good = submit(user, "valid", data)
        duplicate = submit(user, "duplicate", data * 2)
        bad = submit(user, "bad", b"<urn:x> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:research:Claim> .\n")
        lost = submit(user, "lost", data)
        post(ACT, pin)
        check = good + "/advance"
        approve = good + "/approve"
        post(approve, {}, 428)
        user(check, {}, 403)
        assert hidden(check, {}, 422) == {"error": "graph write rejected"}
        assert not post(check, {})["validated"]
        post(approve, {}, 428)
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        assert not post(check, {})["validated"]
        assert post(check, {})["validated"]
        post(ACT, {**pin, "expected_generation": 1, "id": "two"})
        post(approve, {}, 428)
        assert not post(check, {})["validated"]
        assert not post(check, {})["validated"]
        assert post(check, {})["validated"]
        assert post(check, {})["validated"]
        assert signed_post(origin, signer, approve, {}, 422, secret=f"{3:064x}") == {"error": "graph write rejected"}
        receipt = post(approve, {})
        assert receipt["outcome"] == "approved" and post(approve, {}) == receipt
        post(check, {}, 409)
        for done in (False, False, True):
            assert post(duplicate + "/advance", {})["validated"] == done
        assert post(duplicate + "/approve", {})["outcome"] == "approved"
        assert post(bad + "/advance", {})["validated"]
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        assert post(bad + "/approve", {}, 422) == {"error": "graph write rejected"}
        assert post(bad + "/reject", {})["outcome"] == "rejected"
        assert not post(lost + "/advance", {})["validated"]
        post("/grants/user2/revoke", {})
        post(lost + "/advance", {}, 404)
        assert post(lost + "/approve", {})["outcome"] == "ineligible"
    with closing(sqlite3.connect(project_db(state))) as db:
        assert not db.execute("SELECT 1 FROM rdf_proposal_schema").fetchall()


if __name__ == "__main__":
    run(exercise)
