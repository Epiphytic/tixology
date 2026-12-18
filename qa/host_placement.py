"""Race independently attested static hosts against a single authoritative lease."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from time import perf_counter

from manifest_registry import public
from signing import OPERATOR
from workflow_rework_profile import signed


def race_hosts(origin, signer):
    project = "/projects/placement"
    names = {3: "north", 5: "south"}
    sessions = {actor: public(signer, actor) for actor in names}

    def send(method, path, body=None, *, actor=1, expect=200):
        return signed(origin, signer, method, project + path, body, actor=actor, expect=expect)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    policy = "/eligibility-policy"
    label = {"type": "label", "matching": "any", "mode": "mandatory"}
    send("PUT", policy, {"version": 1, "expected_revision": 0, "fields": {
        "project.host": dict(label, allowed_values=list(names.values())),
        "host.os": dict(label, allowed_values=["linux", "macos"]),
    }})

    def create(task, hosts):
        requirements = {"project.host": hosts, "host.os": "linux"}
        send("POST", "/nodes", {"id": task, "path": f"/task/{task}/", "title": task,
                                 "document": {"execution_requirements": requirements}}, expect=201)

    create("build", list(names.values()))
    for actor, host in names.items():
        worker = public(signer, actor - 1)
        for role, recipient in [("worker", worker), ("session", sessions[actor])]:
            send("POST", "/grants", {"id": f"{host}-{role}", "parent_id": "root-task",
                                     "recipient": recipient, "branch": "/task/",
                                     "actions": ["read", "claim"]}, expect=201)
        assert send("GET", "/tasks/ready", actor=actor) == []
        send("PUT", policy + "/sessions/" + sessions[actor], {
            "worker": worker, "policy_revision": 1, "branch": "/task/", "ttl_seconds": 300,
            "capabilities": {"project.host": host, "host.os": "linux"},
        })
        assert [row["id"] for row in send("GET", "/tasks/ready", actor=actor)] == ["build"]

    version = send("GET", "/nodes/build")["version"]
    gate = Barrier(2)

    def claim(actor, *, race=False):
        selection = {"version": 1, "policy_revision": 1,
                     "capabilities": {"project.host": names[actor], "host.os": "linux"}}
        body = {"lease_seconds": 120, "worker_selection": selection, "exact": {
            "operation_id": f"{actor:064x}", "path": "/task/build/", "signer": sessions[actor],
            "grant": names[actor] + "-session", "version": version, "previous_generation": None,
        }}
        if race:
            gate.wait(timeout=10)
        return send("POST", "/tasks/build/claim", body, actor=actor, expect=(200, 409))

    start = perf_counter()
    with ThreadPoolExecutor(max_workers=2) as pool:
        replies = dict(zip(names, pool.map(lambda actor: claim(actor, race=True), names)))
    elapsed = perf_counter() - start
    winner, = [actor for actor, reply in replies.items() if "generation" in reply]
    other, = [actor for actor in names if actor != winner]
    assert replies[winner]["claim_grant_id"] == names[winner] + "-session"
    assert claim(winner) == replies[winner]
    assert "generation" not in claim(other)
    create("followup", names[winner])
    create("review", names[other])
    for task, allowed, denied in [("followup", winner, other), ("review", other, winner)]:
        assert task not in {row["id"] for row in send("GET", "/tasks/ready", actor=denied)}
        route = f"/tasks/{task}/claim"
        send("POST", route, {"lease_seconds": 60}, actor=denied, expect=409)
        received = send("POST", route, {"lease_seconds": 60}, actor=allowed)
        assert received["claim_grant_id"] == names[allowed] + "-session"
    print(f"Two attested hosts raced in {elapsed*1000:.1f} ms. One exact lease, "
          "stable replay, same-host follow-up and independent review verified.")
