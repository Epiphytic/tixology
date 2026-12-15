"""Qualify queue choices with disposable signed hosts and fresh Sol command traces."""

import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import patch

import agent_cli_baseline as baseline
from agent_knowledge_trials import MODEL
from run import native, worker
from signing import OPERATOR
from test_agent_queue_guidance import QUEUE_FILES, section
from workflow_rework_profile import signed


def exercise(args, host):
    with TemporaryDirectory(prefix="queue-guidance-") as temp, host(Path(temp)) as origin:
        project = "guide"
        def call(method, route, data, expect=200):
            return signed(origin, args.signer, method, f"/projects/{project}{route}",
                          data, actor=1, expect=expect)

        def cli(*words, expected=0):
            result = subprocess.run(
                [args.cli, *words], cwd=temp, timeout=15, capture_output=True,
                env={"HOME": temp, "PATH": "/usr/bin:/bin", "TIXOLOGY_ORIGIN": origin,
                     "TIXOLOGY_PROJECT": project, "TIXOLOGY_SECRET_KEY": f"{1:064x}"})
            assert result.returncode == expected, (words, result.returncode)
            return json.loads(result.stdout)

        call("POST", "/bootstrap", {"recipient": OPERATOR}, 201)
        call("POST", "/phases", {"id": "delivery", "path": "/task/delivery/"}, 201)
        call("POST", "/phases/delivery/accept", {"tasks": []})
        for task in ("demo-11", "demo-12", "demo-13", "demo-14"):
            branch = "" if task == "demo-14" else "delivery/"
            call("POST", "/nodes", {"id": task, "path": f"/task/{branch}{task}/",
                                    "title": task}, 201)
            call("POST", f"/tasks/{task}/accept", {})
        call("POST", "/edges", {"from_id": "demo-12", "to_id": "demo-11",
                               "kind": "depends_on"}, 201)
        call("POST", "/tasks/demo-11/claim", {"lease_seconds": 600})
        lease = call("POST", "/tasks/demo-13/claim", {"lease_seconds": 600})
        call("POST", "/tasks/demo-13/complete", {"token": lease["token"]})
        pages = {}
        for label, options in (("all", []), ("batch", ["--phase", "delivery"]),
                               ("branch", ["--path", "/task/delivery/"]),
                               ("audit", ["--completed-only"])):
            cmd = ["list", *options, "--json"]
            page = cli(*cmd)
            rows = [{key: item[key] for key in ("id", "status")} for item in page["items"]]
            pages[label] = (cmd, {"items": rows, "next_cursor": page["next_cursor"]})
        assert pages["branch"][1] == pages["batch"][1]
        assert {x["id"]: x["status"] for x in pages["batch"][1]["items"]} == {
            "demo-11": "claimed", "demo-12": "blocked"}, pages
        assert {x["id"] for x in pages["all"][1]["items"]} == {"demo-11", "demo-12", "demo-14"}
        assert [x["id"] for x in pages["audit"][1]["items"]] == ["demo-13"]
        assert [x["id"] for x in cli("ready")] == ["demo-14"]
        first = cli("list", "--phase", "delivery", "--json", "--limit", "1")
        second = cli("list", "--phase", "delivery", "--json", "--limit", "1",
                     "--cursor", first["next_cursor"])
        assert second["next_cursor"] is None
        assert first["items"] + second["items"] == cli("list", "--phase", "delivery", "--json")["items"]
        pages["cursor"] = (["list", "--phase", "delivery", "--json", "--cursor", "next-page"],
                           {"items": pages["batch"][1]["items"][1:], "next_cursor": None})
        pages["first"] = (pages["batch"][0], {"items": pages["batch"][1]["items"][:1],
                                               "next_cursor": "next-page"})
        for task in ("demo-11", "demo-12"):
            state = cli("status", task)
            pages[task] = (["status", task], {key: state[key] for key in ("id", "status")})
        cli("graph", "dependencies", "--task", "demo-12")
        current = cli("graph", "check", "--json")
        proposal = Path(temp) / "plan.json"
        proposal.write_text(json.dumps({"changes": [
            {"op": "add", "kind": "depends_on", "from": "demo-11", "to": "demo-12"}]}))
        preview = cli("graph", "check", "--proposed", "plan.json", "--json", expected=5)
        assert preview["proposed"]["outcome"] == "infeasible"
        assert cli("graph", "check", "--json") == current
        return pages


def trial(label, pages, source, codex):
    prompt = {"all": "What tix remain in the queue?",
              "batch": "Which of the new tix in the delivery phase remain?",
              "branch": "What tix remain under the /task/delivery/ branch?",
              "pages": "Which tix remain in the delivery phase? Check every page.",
              "ids": "Check status only for ticket IDs demo-11 and demo-12, in order. Which are unfinished?",
              "audit": "Audit successful completions. Which tix completed?"}[label]
    labels = {"pages": ["first", "cursor"], "ids": ["demo-11", "demo-12"]}.get(label, [label])
    commands, responses = zip(*(pages[name] for name in labels), strict=True)
    case = {"prompt": prompt + " Return one JSON object with only the field ids containing a sorted array of ticket IDs. Use JSON mode for lists. Run one command per tool call.",
            "steps": list(commands), "responses": list(responses),
            "answer": {"ids": sorted(x["id"] for r in responses for x in r.get("items", [r]))}}
    original = baseline.prepare
    def prepare(case, root, **kwargs):
        original(case, root, **kwargs)
        (root / "AGENTS.md").write_text(section(source))
    with patch.object(baseline, "prepare", prepare):
        result = baseline.agent(case, codex, MODEL, 90)
    print(label, source.name, commands, result, flush=True)
    return result["success"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("cli", "native", "signer"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--codex", type=Path)
    args = parser.parse_args()
    one = exercise(args, lambda p: native(p, executable=args.native))
    two = exercise(args, lambda p: worker(p, config=args.worker_config, _build=lambda *_: None))
    assert one == two
    print("Signed queue pages match on SQLite and workerd", flush=True)
    if args.codex:
        for source, pages in zip(QUEUE_FILES, (one, two), strict=True):
            for label in ("ids", "branch", "pages", "all", "batch", "audit"):
                if not trial(label, pages, source, args.codex):
                    raise SystemExit("trace mismatch")


if __name__ == "__main__":
    main()
