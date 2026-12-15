"""Check that a refused execution brief stops the waiting CLI after one POST."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from approval_recovery import post_statuses, trace_events
from run import ROOT, native, suite_worker


def exercise(cli, origin, state, status):
    project = f"brief-refusal-{status}"
    env = dict(PATH=os.environ["PATH"], HOME=str(state), TIXOLOGY_ORIGIN=origin,
               TIXOLOGY_PROJECT=project, TIXOLOGY_SECRET_KEY=f"{1:064x}",
               XDG_CONFIG_HOME=str(state / "config"), XDG_STATE_HOME=str(state / "state"))

    def invoke(*args, data=None):
        return subprocess.run([cli, *args], cwd=state, env=env, capture_output=True,
                              input=json.dumps(data).encode() if data else None, timeout=15)

    def send(method, route, data=None):
        args = ["--json", "-"] if data else []
        result = invoke("request", method, route, *args, data=data)
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    invoke("bootstrap").check_returncode()
    refs = [{"kind": "node", "id": f"ref-{i}"} for i in range({200: 6, 409: 1, 413: 13}[status])]
    if status != 409:
        for ref in refs:
            name = ref["id"]
            send("POST", "/nodes", {"id": name, "title": name, "path": f"/spec/{name}/",
                                    "document": {"description": "x" * 42000}})
    send("POST", "/nodes", {"id": "target", "title": "Target", "path": "/task/target/",
                            "document": {"required_references": refs}})
    commands = [["claim-next", "--wait"]]
    if status != 200:
        commands.append(["claim", "target"])
    for command in commands:
        result = invoke("--debug", *command, "--execution-brief")
        if status == 200:
            assert result.returncode == 0, result.stderr
            claim = json.loads(result.stdout)
            envelope = claim["execution_brief"]
            payload = envelope["payload"]
            wire = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
            assert sha256(wire).hexdigest() == envelope["sha256"]
            assert payload["generation"] == claim["generation"]
            assert len(payload["references"]) == len(refs)
            assert all(item["document"]["description"] == "x" * 42000 for item in payload["references"])
        else:
            assert result.returncode and not result.stdout
        assert post_statuses(result.stderr) == [status], result.stderr
        events = list(trace_events(result.stderr))
        assert not any(event.get("kind") == "retry" for event in events)
        requests = [event for event in events if event.get("kind") == "request"]
        assert requests[-1]["http_status"] == status
        expected = "claimed" if status == 200 else "open"
        assert send("GET", "/tasks/target/status")["status"] == expected
        print(f"{command[0]} HTTP {status}, one POST, task {expected}")

    if status == 200:
        send("POST", "/nodes", {"id": "title-only", "title": "Title only", "path": "/task/title-only/"})
        direct = invoke("--debug", "claim", "title-only", "--execution-brief")
        assert direct.returncode == 0, direct.stderr
        assert post_statuses(direct.stderr) == [200]
        task = json.loads(direct.stdout)["execution_brief"]["payload"]["task"]
        assert task["id"] == "title-only" and task["document"] is None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, choices=("native", "workerd"))
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--native", type=Path)
    args = parser.parse_args()
    cli = args.cli
    if not cli:
        manifest = ROOT / "crates/cli/Cargo.toml"
        build = subprocess.run(["cargo", "build", "--locked", "--manifest-path", manifest,
                                "--bin", "tixology", "--message-format=json"],
                               check=True, stdout=subprocess.PIPE)
        [cli] = [Path(item["executable"]) for item in map(json.loads, build.stdout.splitlines())
                 if item.get("executable") and item["target"]["name"] == "tixology"]
    with TemporaryDirectory(prefix="ak06-refusal-") as directory:
        root = Path(directory)
        host = (native(root / "server", executable=args.native) if args.host == "native"
                else suite_worker()(root / "server"))
        with host as origin:
            for status in (409, 413, 200):
                exercise(cli.resolve(), origin, root, status)


if __name__ == "__main__":
    main()
