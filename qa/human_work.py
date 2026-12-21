"""Round-trip shared human estimates on disposable native and workerd hosts."""
import argparse
import json
import statistics
import sys
import tempfile
from time import perf_counter

from run import ROOT, native, worker
sys.path.insert(0, str(ROOT / "crates/native/scripts"))
from signing import OPERATOR, build_signer
from workflow_rework_profile import signed


def check(origin, signer, name):
    def send(method, path, body=None, expect=200, raw=False):
        return signed(origin, signer, method, "/projects/human" + path, body,
                      expect=expect, raw=raw)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, 201)
    metadata = {"version": 1, "provenance": "estimated", "difficulty": 8,
                "emotional_cost": 0, "relative_reward": None, "duration_minutes": 50}
    human = {"id": "draft", "title": "Draft", "path": "/task/draft/",
             "document": {"ticket_schema_version": 1, "human_work": metadata}}
    agent = {"id": "build", "title": "Build", "path": "/task/build/"}
    for change in ({"version": 2}, {"difficulty": -1}, {"private_capacity": 8},
                   {"duration_minutes": "long"}):
        doc = {"human_work": metadata | change}
        send("POST", "/nodes", human | {"document": doc}, 400)
    send("POST", "/nodes", human | {"document": human["document"] | {"ticket_schema_version": 2}}, 400)
    for item in (agent, human):
        send("POST", "/nodes", item, 201)
    assert send("GET", "/nodes/draft")["document"] == human["document"]
    doc = {"ticket_schema_version": 1, "human_work": metadata | {"difficulty": 3}}
    patch = {"expected_version": 1, "document": doc}
    send("PATCH", "/nodes/draft", patch)
    send("PATCH", "/nodes/draft", patch, 409)
    assert send("GET", "/nodes/draft")["document"] == doc
    assert not send("GET", "/nodes/build").get("document")
    plan = {"version": 1, "maturity": "captured", "kind": "outcome"}
    outcome = {"id": "idea", "title": "Idea", "path": "/task/idea/",
               "document": {"planning_maturity": plan}}
    send("POST", "/nodes", outcome, 201)

    def ready_ids():
        return {item["id"] for item in send("GET", "/tasks/ready")}

    assert ready_ids() == {"build", "draft"}, ready_ids()
    assert send("GET", "/nodes/idea")["document"]["planning_maturity"] == plan
    send("POST", "/tasks/idea/claim", {"lease_seconds": 60}, 409)

    def edit(state, version=1):
        return {"expected_version": version, "document": {"planning_maturity": state}}

    send("PATCH", "/nodes/idea", {"expected_version": 1, "document": {}}, 400)
    executable = plan | {"maturity": "executable"}
    error = send("PATCH", "/nodes/idea", edit(executable), 400)
    assert "planning" in json.dumps(error), error
    send("PATCH", "/nodes/idea", edit(executable | {"kind": "action"}))
    assert ready_ids() == {"build", "draft", "idea"}
    send("POST", "/tasks/idea/claim", {"lease_seconds": 60})
    version = send("GET", "/nodes/idea")["version"]
    send("PATCH", "/nodes/idea", edit(plan, version), 409)
    roots = [{"id": item["id"], "depth": 0} for item in (agent, human)]
    graph = send("POST", "/exports/jsonld", {"mode": "neighborhood", "roots": roots})
    exported = {
        node["urn:tixology:vocab:id"][0]: json.loads(node["urn:tixology:vocab:document"][0]["@value"])
        for node in graph["@graph"] if "urn:tixology:vocab:document" in node
    }
    assert exported == {"build": None, "draft": doc}, exported
    assert "private_capacity" not in json.dumps(graph)
    for item in (agent, human):
        samples = []
        for _ in range(20):
            start = perf_counter()
            data = send("GET", "/nodes/" + item["id"], raw=True)
            samples.append((perf_counter() - start) * 1000)
        print(name, item["id"], len(data), "bytes, 20 signed reads median",
              round(statistics.median(samples), 2), "ms, max", round(max(samples), 2), "ms")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=["native", "workerd"])
    args = parser.parse_args()
    signer = build_signer()
    for name, runtime in (("native", native), ("workerd", worker)):
        if not args.host or name == args.host:
            with tempfile.TemporaryDirectory() as root, runtime(root) as origin:
                check(origin, signer, name)
