"""Exercise downstream priority on disposable signed SQLite and workerd hosts."""

import argparse
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from run import native, worker
from signing import OPERATOR, build_signer
from workflow_rework_profile import PHASE_REVIEWER, signed


def verify_scope(origin, signer):
    """A visible grandchild behind a hidden node contributes nothing to a scoped queue."""
    def send(method, route, body=None, **options):
        return signed(origin, signer, method, "/projects/rank-scope" + route, body, **options)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    send("POST", "/grants", {
        "id": "team", "parent_id": "root-task", "recipient": PHASE_REVIEWER,
        "branch": "/task/team/", "actions": ["read", "claim"],
    }, expect=201)
    for task, value in (("root", 10), ("independent", 100), ("hidden", 255), ("child", 110)):
        branch = "private" if task == "hidden" else "team"
        send("POST", "/nodes", {"id": task, "path": f"/task/{branch}/{task}/",
             "title": task, "priority": value}, expect=201)
    for child, parent in (("child", "hidden"), ("hidden", "root")):
        send("POST", "/edges", {"from_id": child, "to_id": parent, "kind": "depends_on"}, expect=201)
    assert send("GET", "/tasks/ready")[0]["id"] == "root"
    assert send("GET", "/tasks/ready", actor=2)[0]["id"] == "independent"
    send("POST", "/edges", {"from_id": "child", "to_id": "root", "kind": "depends_on"}, expect=201)
    assert send("GET", "/tasks/ready", actor=2)[0]["id"] == "root"
    send("PATCH", "/nodes/child", {"expected_version": 1, "priority": 50})
    assert send("GET", "/tasks/ready", actor=2)[0]["id"] == "independent"
    claim = send("POST", "/tasks/claim-next", {"lease_seconds": 60}, actor=2)
    assert claim["task"]["id"] == "independent"


def exercise(origin, signer, host, shape, size=120):
    prefix = "/projects/rank-" + shape

    def send(method, route, body=None, **options):
        return signed(origin, signer, method, prefix + route, body, **options)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)

    def create(name, priority=None):
        data = {"id": name, "path": f"/task/{name}/", "title": name}
        if priority is not None:
            data["priority"] = priority
        return send("POST", "/nodes", data, expect=201)

    def depends(child, parent):
        send("POST", "/edges", {"from_id": child, "to_id": parent, "kind": "depends_on"}, expect=201)

    for i in range(size):
        create(f"independent-{i:03}", 200)
    create("root", 10)
    create("urgent", 255)
    edges = []
    if shape == "diamonds":
        parent = "root"
        for i in range(size // 3):
            left, right, end = (f"{letter}{i}" for letter in "abc")
            edges.extend([(left, parent), (right, parent), (end, left), (end, right)])
            parent = end
    elif shape in ("chain", "fan"):
        for i in range(size):
            parent = "root" if i == 0 or shape == "fan" else f"child{i-1}"
            edges.append((f"child{i}", parent))
    for child in dict.fromkeys(child for child, _ in edges):
        create(child, 10)
    for child, parent in edges:
        depends(child, parent)

    expected = [f"independent-{i:03}" for i in range(size)]
    expected.insert(0 if edges else size, "root")
    expected.insert(0, "urgent")
    samples = []
    for _ in range(10):
        start = perf_counter()
        page = send("GET", "/tasks/ready")
        samples.append(1000 * (perf_counter() - start))
        assert [row["id"] for row in page] == expected[:100], (shape, page[0])
    tail = send("GET", "/tasks/ready?after=" + page[-1]["path"])
    assert [row["id"] for row in tail] == expected[100:], (shape, tail)
    start = perf_counter()
    lease = send("POST", "/tasks/claim-next", {"lease_seconds": 60})
    elapsed = 1000 * (perf_counter() - start)
    assert lease["task"]["id"] == expected[0], lease["task"]["id"]
    send("POST", "/tasks/urgent/complete", {"token": lease["token"]})
    assert send("GET", "/tasks/ready")[0]["id"] == expected[1]
    print(f"{host} {shape} eligible={len(expected)} edges={len(edges)} "
          f"ready n=10 median={median(samples):.2f}ms max={max(samples):.2f}ms "
          f"claim-next={elapsed:.2f}ms", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=["native", "workerd"])
    args = parser.parse_args()
    signer = build_signer()
    for name, runtime in (("native", native), ("workerd", worker)):
        if args.host and args.host != name:
            continue
        with TemporaryDirectory() as directory, runtime(directory) as origin:
            verify_scope(origin, signer)
            for shape in ("flat", "chain", "fan", "diamonds"):
                exercise(origin, signer, name, shape)
