"""Exercise signed queue editing and scoped phase discovery on disposable hosts."""

import argparse
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from run import ROOT, native, worker

sys.path.insert(0, str(ROOT / "crates/native/scripts"))
from signing import build_signer
from workflow_cli_pin_upgrade import PROJECT, cli
from workflow_rework_profile import PHASE_REVIEWER, signed


def exercise(binary, host, name):
    with TemporaryDirectory() as directory, host(directory) as origin:
        def invoke(*args, body=None):
            return cli(binary, Path(directory), *args, origin=origin,
                       stdin=json.dumps(body) if body is not None else None)

        invoke("bootstrap")
        invoke("phase", "register", "ship", "--path", "/task/ship/")
        listing = json.loads(invoke("phase", "list"))
        assert listing == {"items": [{"id": "ship", "path": "/task/ship/"}],
                           "next_after": None}, listing
        invoke("phase", "register", "private", "--path", "/task/private/")
        invoke("request", "POST", "/grants", "--json", "-", body={
            "id": "team", "parent_id": "root-task", "recipient": PHASE_REVIEWER,
            "branch": "/task/ship/", "actions": ["read"],
        })
        scoped = signed(origin, build_signer(), "GET", f"/projects/{PROJECT}/phases", actor=2)
        assert scoped == listing, scoped
        page = json.loads(invoke("phase", "list", "--after", "private"))
        assert page == listing, page
        invoke("phase", "append", "ship", "first", "First")
        invoke("create", "second", "Second", "--phase", "ship",
               "--description", "Ship the update", "--criterion", "Report the version")
        doc = json.loads(invoke("read", "second"))["document"]
        assert doc["description"] == "Ship the update"
        assert doc["acceptance_criteria"] == ["Report the version"]
        ids = ("first", "second")

        def priorities():
            return [json.loads(invoke("read", task))["priority"] for task in ids]

        assert priorities() == [10, 10]
        started = perf_counter()
        for priority in (0, 255):
            report = json.loads(invoke("priority", str(priority), *ids))
            assert report["total"] == 2 and all(row["updated"] for row in report["items"])
            assert priorities() == [priority, priority]
        print(f"{name} two bulk edits plus four reads {(perf_counter()-started)*1000:.1f} ms")
        for task in ids:
            invoke("accept", task)
        explained = json.loads(invoke("ready", "--json", "--explain"))
        assert set(ids) == {row["task"]["id"] for row in explained["tasks"]}
        assert set(ids) == {row["id"] for row in json.loads(invoke("ready", "--json"))}
        listed = json.loads(invoke("list", "--json"))
        assert listed["total"] == 2 and set(ids) == {row["id"] for row in listed["items"]}
        assert "updates" in json.loads(invoke("comments", "first", "--json"))
        for task in ("common", "unique"):
            invoke("create", task, task)
        for child, parent in (("first", "common"), ("second", "common"), ("first", "unique")):
            invoke("request", "POST", "/edges", "--json", "-", body={
                "from_id": child, "to_id": parent, "kind": "depends_on",
            })
        comparison = json.loads(invoke("graph", "compare", *ids))
        assert comparison["task"]["direct"] == ["common", "unique"], comparison
        assert comparison["other"]["direct"] == ["common"], comparison
        assert comparison["shared"] == ["common"], comparison


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--host", choices=["native", "workerd"])
    args = parser.parse_args()
    for name, runtime in (("native", native), ("workerd", worker)):
        if not args.host or args.host == name:
            exercise(args.binary.resolve(), runtime, name)
