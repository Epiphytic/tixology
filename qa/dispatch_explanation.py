"""Verify signed task explanations against queue and lease behavior."""

from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter, sleep, time
import json
import os
import subprocess

from signing import OPERATOR
from workflow_rework_profile import signed

PROJECT = "/projects/dispatch-explanation"


def exercise(host, signer, cli):
    with TemporaryDirectory(prefix="dispatch-explanation-") as state, host(state) as origin:
        def send(method, route, body=None, *, actor=1, expect=200):
            return signed(origin, signer, method, PROJECT + route, body, actor=actor, expect=expect)

        def cli_call(*arguments):
            with TemporaryDirectory(dir=state) as identity:
                env = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
                env.update(TIXOLOGY_ORIGIN=origin, TIXOLOGY_PROJECT=PROJECT.split("/")[-1],
                           TIXOLOGY_SECRET_KEY=f"{1:064x}", HOME=identity,
                           XDG_CONFIG_HOME=identity, XDG_STATE_HOME=identity)
                reply = subprocess.check_output([cli, *arguments], cwd=identity, env=env, text=True, timeout=15)
                return json.loads(reply)

        def task(id, scope="scope"):
            send("POST", "/nodes", {"id": id, "path": f"/task/{scope}/{id}/", "title": id}, expect=201)

        def reasons(reply):
            return [blocker["code"] for blocker in reply["blockers"]]

        send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
        send("POST", "/rules/builder/promote", {"expected_revision": 0, "selector": {"ticket": "governed"},
             "lifecycle": {"required_skills": ["release"]}}, expect=201)
        task("governed")
        until = int(time()) + 4
        send("POST", "/tasks/governed/defer", {"until": until, "reason": "Wait for maintenance",
             "operation_key": "timed-policy-wait", "expected_sequence": 0})
        route = "/tasks/governed/why"
        before = cli_call("why", "governed")
        assert reasons(before) == ["deferred", "lifecycle_policy"], before
        assert before["blockers"][0]["until"] == until
        assert reasons(cli_call("blocked")["tasks"][0]) == reasons(before)
        assert send("GET", "/tasks/ready") == []
        assert send("POST", "/tasks/claim-next", {"lease_seconds": 30}) is None
        sleep(max(0, until - time()) + 0.1)
        assert reasons(send("GET", route)) == ["lifecycle_policy"]
        assert send("POST", "/tasks/claim-next", {"lease_seconds": 30}) is None

        task("prerequisite", scope="private")
        send("POST", "/edges", {"from_id": "governed", "to_id": "prerequisite",
             "kind": "depends_on"}, expect=201)
        public_key = subprocess.check_output([signer, "pubkey"], text=True,
                                             env={**os.environ, "TIXOLOGY_SECRET_KEY": f"{2:064x}"}).strip()
        send("POST", "/grants", {"id": "scope-reader", "parent_id": "root-task", "recipient": public_key,
             "branch": "/task/scope/", "actions": ["read"]}, expect=201)
        visible = send("GET", route, actor=2)
        assert "claim_authority" in reasons(visible)
        dependency = next(blocker for blocker in visible["blockers"] if blocker["code"] == "task_prerequisite")
        assert dependency["readable_tasks"] == []
        assert "private" not in str(visible) and "prerequisite" not in dependency["readable_tasks"]
        send("GET", "/tasks/prerequisite/why", actor=2, expect=404)

        task("ready")
        ready = cli_call("ready", "--explain")["tasks"]
        assert {entry["task"]["id"] for entry in ready} == {"prerequisite", "ready"}
        assert all(entry["explanation"]["eligible"] and entry["explanation"]["blockers"] == [] for entry in ready)
        lease = send("POST", "/tasks/ready/claim", {"lease_seconds": 120})
        resumed = send("GET", "/tasks/ready/why")
        assert resumed["resumable"] and resumed["next_action"] == "resume_claim"
        assert resumed["lease"]["expires_at"] == lease["expires_at"]
        assert "token" not in str(resumed)
        assert send("POST", "/tasks/claim-next", {"lease_seconds": 30})["task"]["id"] == "ready"

        for i in range(64):
            task(f"candidate-{i:03}")
        first_page = send("GET", "/tasks/blocked")
        assert first_page["tasks"] == [] and first_page["next_cursor"]
        second_page = cli_call("blocked", "--after", first_page["next_cursor"])
        assert [row["id"] for row in second_page["tasks"]] == ["governed"]
        assert second_page["next_cursor"] is None
        for endpoint in ["/tasks/ready", "/tasks/ready?explain=1", "/tasks/blocked"]:
            samples = []
            for _ in range(5):
                start = perf_counter()
                send("GET", endpoint)
                samples.append((perf_counter() - start) * 1000)
            print(f"{endpoint} median_ms={median(samples):.2f} max_ms={max(samples):.2f}", flush=True)
