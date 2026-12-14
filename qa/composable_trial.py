"""Exercise the PR 350 backlog and an independent simulated human on local hosts."""
from functools import partial
from tempfile import TemporaryDirectory

from run import native, worker
from test_composable_plan import BACKLOG
from test_lifecycle_staged_admission import OPERATOR, build_signer, signed
from workflow_preview_gate import REVIEWER
from workflow_lifecycle_first_event import BUILDER


def exercise(origin, signer):
    send = partial(signed, origin, signer)
    project = "/projects/composable-trial"
    send("POST", project + "/bootstrap", {"recipient": OPERATOR}, expected=201)
    batch = {"format": "beads", "source": "composable-v1",
             "destination": "/task/composable/", "content": BACKLOG.read_text()}
    for counter in ("created", "skipped"):
        result = send("POST", project + "/imports", batch)
        assert result[counter] == len(batch["content"].splitlines()), result
    ready = send("GET", project + "/tasks/ready")
    assert sorted(t["title"].split()[0] for t in ready) == ["A1", "D1"], ready
    send("POST", project + "/nodes", {"id": "trial", "path": "/task/trial/", "title": "Trial"}, expected=201)
    for name, key, actions in (("author", BUILDER, ["suggest", "approve"]), ("human", REVIEWER, ["approve"])):
        send("POST", project + "/grants", {
            "id": name, "parent_id": "root-task", "branch": "/task/trial/",
            "recipient": key, "actions": ["read", *actions], "delegable": False,
        }, expected=201)
    for decision in ("reject", "approve"):
        change = {"kind": "follow_up", "parent_id": "trial", "expected_version": 1,
                  "id": "trial-" + decision, "title": "Rehearse " + decision}
        proposal = send("POST", project + "/proposals", change, actor=3, expected=201)
        route = project + "/proposals/" + proposal["id"]
        review = send("GET", route, actor=2)
        assert review["outcome"] == "pending" and review["change"] == change, review
        action = route + "/" + decision
        send("POST", action, actor=3, expected=403)
        receipt = send("POST", action, actor=2)
        assert receipt["reviewer"] == REVIEWER and receipt["proposer"] == BUILDER
        assert receipt["outcome"] == {"approve": "approved", "reject": "rejected"}[decision]
        assert send("POST", action, actor=2) == receipt
        send("GET", project + "/nodes/" + change["id"], expected=200 if decision == "approve" else 404)
    print("Verified backlog replay, A1/D1 eligibility and simulated human Nostr decisions")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "worker"))
    host = {"native": native, "worker": worker}[parser.parse_args().host]
    signer = build_signer()
    with TemporaryDirectory() as state, host(state) as origin:
        exercise(origin, signer)
