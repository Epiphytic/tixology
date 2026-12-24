"""Exercise the installed Tix CLI with synthetic, scoped signers on both local hosts."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
import time
from unittest.mock import patch

from run import ROOT, native, suite_worker
from signing import OPERATOR, build_signer
import workflow_rework_profile as flow

sys.path.insert(0, str(ROOT/"integrations/native-pool"))
import retrospective_history as history
import retrospective_review as review
import retrospective_measure as measure


def exercise(origin, signer, state):
    def send(*args, **kwargs):
        return flow.signed(origin, signer, *args, **kwargs)

    def read(project, task, db):
        env = dict(HOME=str(state), PATH=os.environ["PATH"], XDG_CONFIG_HOME=str(state/"config"),
                   XDG_STATE_HOME=str(state/"app"), TIXOLOGY_ORIGIN=origin,
                   TIXOLOGY_PROJECT=project, TIXOLOGY_SECRET_KEY=f"{2:064x}")
        scope = dict(origin=origin, project=project, public_key=flow.PHASE_REVIEWER)
        with patch.dict(os.environ, env, clear=True):
            return history.scan(db, scope, task, lambda *args: history.cli(*args))

    flow.bootstrap(send)
    path, rev, grant, enrolled = flow.initial_attempt(send, "example")
    art, receipt = flow.build_artifact(send, path, rev, grant, 1)
    actor, request = flow.review_request(send, path, rev, 1, enrolled, art, receipt, request_changes=True)
    rejection = send("POST", path+"/attempts/1/reviews", request, actor=actor)
    replacement = send("POST", flow.PROJECT+"/tasks/provision", flow.grant_request("example", rev, rejection),
                       actor=6, expect=201)["grants"][0]["id"]
    new = send("POST", path+"/attempts/2/enroll", flow.enrollment_request(rev, rejection, replacement), actor=3)
    art, receipt = flow.build_artifact(send, path, rev, replacement, 2)
    flow.finish_reviews(send, path, rev, new, art, receipt)

    base = "/projects/events"
    send("POST", base+"/bootstrap", {"recipient": OPERATOR}, expect=201)
    for name in ("visible", "hidden"):
        send("POST", base+"/nodes", dict(id=name, path=f"/task/{name}/", title="PRIVATE"), expect=201)
    send("POST", base+"/grants", dict(id="reader", parent_id="root-task", recipient=flow.PHASE_REVIEWER,
                                      branch="/task/visible/", actions=["read"]), expect=201)
    route = base+"/tasks/visible"
    claim = send("POST", route+"/claim", dict(lease_seconds=300))
    now = time.time_ns()//1000000
    run = f"{now:012x}70008000000000000001"
    send("POST", route+"/actions/runs", dict(project="events", task="visible", generation=claim["generation"],
         run_id=run, worktree_id="3"*32, host="codex"), expect=(200, 201))
    for i in range(21):
        send("POST", route+"/turn", dict(token=claim["token"], claim=claim["claim_id"],
             turn_id=f"turn-{i}", comment="PRIVATE tix status wrong syntax on tix 1.50.0" if i == 0 else "PRIVATE"))
    for i in range(101):
        event = dict(event_id=f"event-{i}", observed_at=now//1000, type="command_execution", version=1,
                     payload=dict(command="tix status PRIVATE", duration_ms=15, completed_at_ms=now-100+i, exit_code=int(i < 2)))
        send("POST", route+"/actions", dict(run_id=run, events=[event]), expect=(200, 201))
    for i, outcome in enumerate(("interrupted", "success")):
        if i:
            run = run[:-1]+"2"
            send("POST", route+"/actions/runs", dict(project="events", task="visible",
                 generation=claim["generation"], run_id=run, worktree_id="3"*32, host="codex"), expect=(200, 201))
        send("POST", route+"/actions", dict(run_id=run, events=[
            dict(event_id="end", observed_at=now//1000, type="run_end", version=1,
                 payload=dict(outcome=outcome))]), expect=(200, 201))
    send("POST", route+"/complete", dict(token=claim["token"], revision=claim["revision"]))
    start = time.monotonic()
    with closing(sqlite3.connect(state/"cache")) as db:
        wf = read("rework-profile", "example", db)
        assert {e["attempt"] for e in wf["events"] if e["source"] == "review_receipts"} == {1, 2}, wf
        data = read("events", "visible", db)
        assert data["status"] == "completed" and len(data["events"]) == 125, data.get("gaps")
        assert sum(e["outcome"] == "failed" for e in data["events"]) == 2
        report = review.analyze([data], lambda _: json.dumps([
            dict(id=i, cause="harness", confidence="high") for i in range(2)]))
        retry, = report["excluded"]
        assert retry["category"] == "retry" and retry["recovered"] == 1 and retry["avoidable_ms"] == 15
        assert report["findings"][0]["category"] == "syntax"
        assert {e["outcome"] for e in data["events"] if e["kind"] == "run_end"} == {"interrupted", "success"}
        assert any(e.get("signals") == ["syntax"] for e in data["events"])
        assert sum(e.get("duration_ms", 0) for e in data["events"]) == 1515
        assert data == read("events", "visible", db)
        assert read("events", "hidden", db)["events"] == []
        assert "PRIVATE" not in json.dumps(data) and b"PRIVATE" not in (state/"cache").read_bytes()
    print(f"2 attempts and 125 events with replay and scope denial in {time.monotonic()-start:.3f}s", flush=True)


    # A separate six-run workload exercises real registration, action timestamps and pagination.
    route = base+"/tasks/hidden"
    send("POST", base+"/grants", dict(id="measure-reader", parent_id="root-task",
         recipient=flow.PHASE_REVIEWER, branch="/task/hidden/", actions=["read"]), expect=201)
    claim = send("POST", route+"/claim", dict(lease_seconds=300))
    attempts = []
    stamp = int(time.time()) - 60
    for i in range(6):
        at = stamp+5*i
        run = f"{at*1000:012x}7000800000000000000{i}"
        send("POST", route+"/actions/runs", dict(project="events", task="hidden", generation=claim["generation"],
             run_id=run, worktree_id="3"*32, host="codex"), expect=(200, 201))
        events = [dict(event_id="start", observed_at=at, type="run_start", version=1, payload={}),
                  dict(event_id="cmd", observed_at=at+1, type="command_execution", version=1,
                       payload=dict(command="tix status [redacted]", completed_at_ms=(at+1)*1000+50, exit_code=int(i<3))),
                  dict(event_id="end", observed_at=at+2, type="run_end", version=1, payload=dict(outcome="success"))]
        send("POST", route+"/actions", dict(run_id=run, events=events), expect=(200,201))
        attempts.append(dict(task="hidden",attempt=history.digest(run),workload="fixture",command_capture=True,
                             collector="2",version="1.0.0" if i<3 else "1.1.0"))
    fix = dict(ticket="visible", problem="status/retry", pr=1, review="fixture", before="1.0.0",
               version="1.1.0", workload="fixture", deployment="fixture", adopted_us=(stamp+14)*1000000, attempts=attempts)
    start = time.monotonic()
    with closing(sqlite3.connect(":memory:")) as db:
        sample = read("events","hidden",db)
    result = measure.measure([fix],[sample],[],lambda _:dict(merge="c"*40,merged_us=stamp*1000000),None)
    metrics = result["results"][0]["metrics"]
    assert metrics["failures"]["difference_per_attempt"] == 1, result
    assert metrics["elapsed_ms"]["outcome"] == "no_improvement"
    assert metrics["tokens"]["outcome"] == "insufficient_data" and result["net_tokens"] is None
    print(f"6 signed attempts read and compared in {time.monotonic()-start:.3f}s",flush=True)


if __name__ == "__main__":
    signer = build_signer()
    for host in (native, suite_worker()):
        with TemporaryDirectory() as tmp, host(Path(tmp), workflow_role_preview=True) as origin:
            exercise(origin, signer, Path(tmp))
