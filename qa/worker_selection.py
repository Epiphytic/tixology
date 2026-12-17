"""Verify advisory worker selection on disposable SQLite and workerd hosts."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sys
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier, Thread
from time import perf_counter
from urllib.parse import quote

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "crates/native/scripts"))

from signing import OPERATOR, build_signer
from slot2_exact_claim import BUILDER, signed


def selection_query(path, selection):
    return path + ("&" if "?" in path else "?") + "worker_selection=" + quote(
        json.dumps(selection, separators=(",", ":")), safe="")


def exercise(origin, signer):
    def send(method, path, body=None, **kwargs):
        return signed(origin, signer, method, "/projects/worker-selection" + path, body, **kwargs)

    def create(task, requirements=None, priority=100):
        document = {} if requirements is None else {"execution_requirements": requirements}
        return send("POST", "/nodes", {"id":task, "path":f"/task/{task}/", "title":task,
                    "priority":priority, "document":document}, expect=201)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    requirements = {"harness":["codex","claude"], "llm":"example", "sandbox":"workspace",
                    "network":"restricted", "host.os":"macos", "host.arch":"aarch64", "custom.cpu":"fast"}
    matching = {**requirements, "harness":"codex"}
    create("constrained", requirements, 255)
    create("unrestricted")
    assert [node["id"] for node in send("GET", "/tasks/ready")] == ["unrestricted"]
    selection = {"version":1,"capabilities":matching,"policy_revision":0}
    assert [node["id"] for node in send("GET", selection_query("/tasks/ready", selection))] == [
        "constrained", "unrestricted"]
    for field in matching:
        incomplete = selection | {"capabilities":{k:v for k,v in matching.items() if k != field}}
        result = send("GET", selection_query("/tasks/constrained/why", incomplete))
        assert result["eligible"] is False
        assert any(item["code"] == "worker_requirements" and item["mismatches"][0]["key"] == field
                   for item in result["blockers"])
    send("GET", selection_query("/tasks/constrained/why", selection), actor=2, expect=404)
    send("POST", "/grants", {"id":"legacy", "parent_id":"root-task","recipient":BUILDER,
         "branch":"/task/unrestricted/","actions":["read","claim"]}, expect=201)
    assert send("POST", "/tasks/claim-next", {"lease_seconds":60}, actor=2)["task"]["id"] == "unrestricted"
    send("POST", "/tasks/constrained/claim", {"lease_seconds":60}, expect=409)
    send("POST", "/tasks/constrained/claim", {"lease_seconds":60,"worker_selection":selection | {
        "policy_revision":1}}, expect=409)
    acquired = send("POST", "/tasks/claim-next", {"lease_seconds":60,"worker_selection":selection})
    assert acquired["task"]["id"] == "constrained"
    assert send("POST", "/tasks/claim-next", {"lease_seconds":60})["generation"] == acquired["generation"]

    create("opt-out", {"harness":"other"})
    ignored = {"version":1,"ignore_preferences":True}
    send("POST", "/tasks/opt-out/claim", {"lease_seconds":60}, expect=409)
    assert send("POST", "/tasks/opt-out/claim", {"lease_seconds":60,"worker_selection":ignored})["task"]["id"] == "opt-out"
    send("POST", "/tasks/opt-out/force", {"lease_seconds":60,"worker_selection":ignored}, actor=2, expect=404)
    assert any(node["id"] == "constrained" for node in send("POST", "/tasks/list", {})["items"])

    create("exact", {"harness":"codex"})
    exact = {"operation_id":"a"*64,"path":"/task/exact/","signer":OPERATOR,"grant":"root-task",
             "version":1,"previous_generation":None}
    body = {"lease_seconds":60,"exact":exact,"worker_selection":selection}
    first = send("POST", "/tasks/exact/claim", body)
    assert send("POST", "/tasks/exact/claim", body)["generation"] == first["generation"]
    send("POST", "/tasks/exact/claim", body | {"worker_selection":ignored}, expect=409)

    create("race", {"harness":"codex"})
    barrier = Barrier(2)

    def race(_):
        barrier.wait(timeout=5)
        return send("POST", "/tasks/race/claim", {"lease_seconds":60,"worker_selection":selection},
                    expect=(200,409))

    with ThreadPoolExecutor(max_workers=2) as contenders:
        results = list(contenders.map(race, range(2)))
        assert sum("generation" in result for result in results) == 1, results

    create("stale", {"custom.cpu":"fast"}, 220)
    field = {"type":"label","matching":"any","mode":"preference","allowed_values":["slow"]}
    send("PUT", "/eligibility-policy", {"version":1,"expected_revision":0,"fields":{"custom.cpu":field}})
    send("GET", selection_query("/tasks/ready", selection), expect=409)
    newer = selection | {"policy_revision":1}
    assert send("GET", selection_query("/tasks/stale/why", newer))["blockers"][0][
        "code"] == "worker_requirements_outside_policy"
    send("POST", "/tasks/stale/claim", {"lease_seconds":60,"worker_selection":ignored}, expect=409)

    create("dependent", {"harness":"other"})
    send("POST", "/edges", {"from_id":"dependent","to_id":"exact","kind":"depends_on"}, expect=201)
    send("POST", "/tasks/dependent/claim", {"lease_seconds":60,"worker_selection":ignored}, expect=409)

    create("page-visible", priority=1)
    lower = 0
    for count in [16, 128, 512]:
        for start in range(lower, count, 64):
            tasks = [{"local_id":f"task-{index:03}","title":f"Fixture {index}", "priority":240,
                      "document":{"execution_requirements":{"harness":"never-match"}}}
                     for index in range(start, min(start+64,count))]
            phase = f"profile-{count}-{start}"
            plan = {"version":1,"operation_key":phase,
                    "phase":{"id":phase,"path":f"/task/{phase}/"},"tasks":tasks}
            preview = send("POST", "/phases/plan/preview", plan)
            send("POST", "/phases/plan", plan | {"expected_digest":preview["digest"]}, expect=201)
        lower = count
        start = perf_counter()
        for _ in range(10):
            if count == 512:
                assert "examination bound" in send("GET", "/tasks/ready", expect=413)["error"]
            else:
                ready = send("GET", "/tasks/ready")
                assert any(task["id"] == "page-visible" for task in ready)
                assert all(not task["path"].startswith("/task/profile-") for task in ready)
        print(f"10 readiness checks with {count} additional mismatches: {(perf_counter()-start)*1000:.1f} ms")


def exercise_dispatch(origin, signer):
    from workflow_dispatch import CLAIM, PROJECT, QUEUE, call_body
    from workflow_lifecycle_first_event import request
    from workflow_phased_coordinator import enroll
    from workflow_schedule import policy, seed

    api = request(origin, signer)
    seed(api)
    policy(api)
    enroll(api, "constrained", document={"execution_requirements":{"harness":"codex"}})
    enroll(api, "plain")
    queue = QUEUE + "&task=constrained"
    selected = {"version":1,"capabilities":{"harness":"codex"}}
    assert api("GET", queue, actor=3)["tasks"] == []
    snapshot = api("GET", selection_query(queue, selected), actor=3)
    assert snapshot["tasks"][0]["task_id"] == "constrained"
    cursor = queue + "&cursor=" + snapshot["cursor"]
    api("GET", cursor, actor=3, status=400)
    assert api("GET", selection_query(cursor, selected), actor=3)["type"] == "replay"
    api("PUT", PROJECT + "/eligibility-policy", {"version":1,"expected_revision":0,"fields":{}})
    api("GET", selection_query(cursor, selected), actor=3, status=400)
    explanation = api("GET", queue.replace("/dispatch?", "/dispatch/why?"), actor=3)
    assert any(blocker["code"] == "worker_requirements" for blocker in explanation["blockers"])
    assert api("POST", CLAIM, call_body("mismatch", "constrained"), actor=3)["task_id"] is None
    body = call_body("matching", "constrained") | {"worker_selection":selected}
    acquired = api("POST", CLAIM, body, actor=3)
    assert acquired["task_id"] == "constrained"
    assert api("POST", CLAIM, body, actor=3)["lease"] == acquired["lease"]
    api("POST", CLAIM, body | {"worker_selection":{"version":1,"ignore_preferences":True}},
        actor=3, status=409)


def exercise_cli(origin, cli, directory):
    calls = []

    class Legacy(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append(self.path)
            self.send_error(404)

        def do_POST(self):
            calls.append(self.path)
            self.send_error(500)

        def log_message(self, *_):
            pass

    environment = {key:value for key,value in os.environ.items() if not key.startswith("TIXOLOGY_")}
    environment.update(TIXOLOGY_SECRET_KEY=f"{1:064x}", XDG_CONFIG_HOME=str(directory / "config"),
                       XDG_STATE_HOME=str(directory / "state"))

    def cli_call(origin, args):
        return subprocess.run([cli,"--origin",origin,"--project","worker-selection",*args],
                              cwd=directory,env=environment,capture_output=True,text=True,timeout=15)

    output = cli_call(origin, ["why","exact","--worker-capabilities",'{"harness":"codex"}'])
    assert output.returncode == 0, output.stderr
    assert json.loads(output.stdout) is not None
    with ThreadingHTTPServer(("127.0.0.1",0), Legacy) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            output = cli_call(f"http://127.0.0.1:{server.server_port}",
                              ["claim-next","--ignore-worker-requirements"])
            assert output.returncode != 0 and "worker selection support" in output.stderr
            assert calls == ["/projects/worker-selection/tasks/worker-selection"], calls
        finally:
            server.shutdown()
            thread.join()



def main():
    from run import native, suite_worker

    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=["native","workerd"], required=True)
    parser.add_argument("--workflow-role-preview", action="store_true")
    parser.add_argument("--cli", type=Path)
    options = parser.parse_args()
    host = native if options.host == "native" else suite_worker()
    if options.workflow_role_preview:
        from workflow_lifecycle_first_event import QUALIFICATION
        from workflow_phased_coordinator import PACKAGE

        os.environ.update({
            "TIXOLOGY_LIFECYCLE_WORKING_ROLES":"1",
            "TIXOLOGY_LIFECYCLE_PHASED_COORDINATOR":PACKAGE.digest,
            "TIXOLOGY_LIFECYCLE_HARNESS_REVISION":QUALIFICATION["harness_revision"],
            "TIXOLOGY_LIFECYCLE_HARNESS_SHA256":QUALIFICATION["harness_sha256"],
            "TIXOLOGY_LIFECYCLE_ENGINE_REVISION":QUALIFICATION["engine_revision"],
        })
    with TemporaryDirectory(prefix="tix-worker-selection-") as state, host(
        state, workflow_role_preview=options.workflow_role_preview,
    ) as origin:
        signer = build_signer()
        exercise(origin, signer)
        if options.workflow_role_preview:
            exercise_dispatch(origin, signer)
        if options.cli:
            exercise_cli(origin, options.cli.resolve(strict=True), Path(state))


if __name__ == "__main__":
    main()
