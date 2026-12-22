"""Exercise fresh and bound claim-next using distinct signed worker scopes."""

import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory

from run import native, worker

PROJECT = "bound-claim-next"


def exercise(origin, directory, cli, upgrade=None):
    directory = directory.resolve()
    env = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
    env.update(TIXOLOGY_ORIGIN=origin, TIXOLOGY_PROJECT=PROJECT,
               XDG_CONFIG_HOME=str(directory / "config"), XDG_STATE_HOME=str(directory / "state"))

    checkout = directory / "checkout"
    subprocess.run(["git", "init", "-q", checkout], check=True, env=env)

    def call(actor, args, *, payload=None, binding=None, ok=True):
        scoped = {**env, "TIXOLOGY_SECRET_KEY": f"{actor:064x}"}
        if binding is not None:
            scoped["TIXOLOGY_TURN_BINDING"] = str(binding)
        result = subprocess.run(
            [cli, *args], cwd=checkout, env=scoped, input=json.dumps(payload) if payload else None,
            capture_output=True, text=True, timeout=30,
        )
        assert (result.returncode == 0) == ok, result.stderr
        if not ok:
            assert not result.stdout
        return result.stdout

    def send(actor, method, route, payload=None, *, ok=True):
        args = ["request", method, route]
        if payload is not None:
            args += ["--json", "-"]
        result = call(actor, args, payload=payload, ok=ok)
        return json.loads(result) if ok else None

    def grant(actor, name, branch, parent, actions):
        send(1, "POST", "/grants", {"id": name, "parent_id": parent,
             "recipient": call(actor, ["pubkey"]).strip(), "branch": branch,
             "actions": actions, "delegable": False})

    send(1, "POST", "/bootstrap", {"recipient": call(1, ["pubkey"]).strip()})
    call(1, ["trace", "enable"])
    before_probe = json.loads(call(1, ["trace", "report"]))["coverage"]["events"]
    assert json.loads(call(1, ["claim-next", "--capabilities"])) == {
        "protocols": [
            "bound-claim-next-v1", "managed-claim-admission-v1",
            "execution-brief-v1", "managed-secret-recipient-v1",
        ],
    }
    after_probe = json.loads(call(1, ["trace", "report"]))["coverage"]["events"]
    for actor, scope in ((2, "alpha"), (3, "beta")):
        grant(actor, f"{scope}-tasks", f"/task/{scope}/", "root-task", ["read", "claim", "suggest"])
        grant(actor, f"{scope}-specs", f"/spec/repository/{scope}/", "root-spec", ["read", "suggest"])
        for name, priority in ((f"{scope}-first", 10), (f"{scope}-next", 0)):
            send(1, "POST", "/nodes", {"id": name, "path": f"/task/{scope}/{name}/",
                 "title": name, "priority": priority, "document": {"description": f"{name} work"}})
        proposed = send(1, "POST", "/imports", {"format": "turtle",
            "destination": f"/spec/repository/{scope}/", "source": f"{scope}-ontology",
            "content": f"<urn:{scope}:contract> <urn:example:observes> <urn:{scope}:result> ."})
        assert isinstance(proposed, dict)

    for actor, scope, other in ((2, "alpha", "beta"), (3, "beta", "alpha")):
        first = f"{scope}-first"
        successor = f"{scope}-next"
        claim = json.loads(call(actor, ["claim-next", "--wait", "--lease-seconds", "900"]))
        assert claim["task"]["id"] == first
        assert claim["token"]
        binding = directory / f"{scope}-binding.json"
        binding.write_text(json.dumps({"project": PROJECT, "ticket": first, "origin": origin,
            "signer": call(actor, ["pubkey"]).strip(), "claim": claim["claim_id"],
            "generation": claim["generation"]}))
        before = send(actor, "GET", f"/tasks/{first}/status")
        bound = json.loads(call(actor, ["claim-next", "--wait"], binding=binding))
        assert bound["view"] == "bound" and "resumed" not in bound
        assert "token" not in bound and claim["token"] not in json.dumps(bound)
        assert all(bound[field] == claim[field] for field in ("claim_id", "generation", "expires_at"))
        assert bound["task"]["id"] == first and bound["revision"] == claim["revision"]
        for view in ("context", "intake"):
            assert [graph["source"] for graph in bound[view]["project_ontologies"]] == [f"{scope}-ontology"]
        assert send(actor, "GET", f"/tasks/{first}/status") == before
        send(actor, "GET", f"/tasks/{other}-first/intake", ok=False)
        call(actor, ["claim-next", "--wait", "--turn-binding", str(directory / "unexpected")],
             binding=binding, ok=False)
        assert not (directory / "unexpected").exists()
        send(actor, "POST", f"/tasks/{first}/complete",
             {"token": claim["token"], "revision": claim["revision"]})
        call(actor, ["claim-next", "--wait"], binding=binding, ok=False)
        assert send(actor, "GET", f"/tasks/{successor}/status")["status"] == "open"
    attempts = json.loads(call(1, ["trace", "report"]))["tasks"]
    assert attempts["observed_attempts"] == 2, attempts
    assert attempts["resumed"] == 0, attempts
    assert before_probe == after_probe, (before_probe, after_probe)

    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"))
    from intake import read_context, save_payload, start_content, worker_content
    from role_guidance import next_information

    for actor, actions in ((4, ["read", "claim"]), (5, ["read", "approve"]),
                           (6, ["read", "claim"])):
        grant(actor, f"rework-{actor}", "/task/rework/", "root-task", actions)
    route = "/tasks/rework"
    review = f"{route}/detached-review"
    send(1, "POST", "/nodes", {"id": "rework", "path": "/task/rework/", "title": "Rework"})
    identity = "b" * 40

    def acquire_submission(builder, lease, suffix):
        submission = f"submit-{suffix}"
        send(builder, "POST", f"{review}/submit", {
            **{name: lease[name] for name in ("token", "claim_id", "generation", "revision")},
            "operation_id": submission, "artifact_head": identity, "evidence": "Original verification",
        })
        acquisition = send(5, "POST", f"{review}/acquire", {
            "handoff_operation_id": submission, "operation_id": f"acquire-{suffix}",
            "lease_seconds": 900,
        })
        return {"handoff_operation_id": submission, "operation_id": f"decision-{suffix}",
                "review_generation": acquisition["review_generation"], "decision": "changes_requested",
                "evidence": "Private reviewer evidence"}

    predecessor, builder = 4, 6
    previous = send(predecessor, "POST", f"{route}/claim", {"lease_seconds": 900})
    reviewer_prompt = next_information("reviewer", task="rework")
    decision_command = re.search(r"`(tix request POST [^`]+)`", reviewer_prompt)
    assert decision_command is not None
    decision_args = shlex.split(decision_command[1])[1:]
    legacy = acquire_submission(predecessor, previous, "legacy")
    if upgrade is not None:
        assert "builder_feedback_supported" not in send(5, "GET", review)
        call(5, decision_args, payload={**legacy, "builder_feedback": "Unsupported"}, ok=False)
    receipt = call(5, decision_args, payload=legacy)
    if upgrade is not None:
        origin = upgrade()
        env["TIXOLOGY_ORIGIN"] = origin
    assert call(5, decision_args, payload=legacy) == receipt
    stale = previous
    previous = send(predecessor, "POST", f"{route}/claim", {"lease_seconds": 900})
    assert previous["generation"] != stale["generation"]
    stale_binding = directory / "retired-review-binding.json"
    save_payload(stale_binding, {
        "project": PROJECT, "ticket": "rework", "origin": origin,
        "signer": call(predecessor, ["pubkey"]).strip(), "claim": stale["claim_id"],
        "generation": stale["generation"],
    })
    call(predecessor, ["claim-next", "--wait"], binding=stale_binding, ok=False)
    feedback = previous["intake"]["detached_review_feedback"]
    assert feedback["status"] == "not_recorded"
    assert feedback["artifact_head"] == identity
    assert feedback["decision_operation_id"] == legacy["operation_id"]
    assert "builder_feedback" not in feedback
    assert legacy["evidence"] not in json.dumps(feedback)

    assert send(5, "GET", review)["builder_feedback_supported"] is True
    decision = acquire_submission(predecessor, previous, "safe")
    decision["builder_feedback"] = "Run the regression test again after the fix"
    call(5, decision_args, payload=decision)

    successor = json.loads(call(builder, ["claim-next", "--wait", "--lease-seconds", "900"]))
    binding_record = {"project": PROJECT, "ticket": "rework", "origin": origin,
                      "signer": call(builder, ["pubkey"]).strip(), "claim": successor["claim_id"],
                      "generation": successor["generation"]}
    binding = directory / "rework-binding.json"
    save_payload(binding, binding_record)
    bound = json.loads(call(builder, ["claim-next", "--wait"], binding=binding))
    scoped = {**env, "TIXOLOGY_SECRET_KEY": f"{builder:064x}", "TIXOLOGY_TURN_BINDING": str(binding)}
    intake = read_context(cli, binding_record, scoped, view="intake", revision=bound["revision"])
    assert intake["detached_review_feedback"] == bound["intake"]["detached_review_feedback"]
    context = directory / "rework-snapshot.json"
    save_payload(context, {"task": bound["task"], "revision": bound["revision"],
                           "context": bound["context"], "intake": intake})
    guide = worker_content(context, binding_record)
    assert "no authorized repository source" in guide
    selector = "jq '.intake.detached_review_feedback'"
    assert selector in guide
    feedback = json.loads(subprocess.check_output(["jq", ".intake.detached_review_feedback", context]))
    assert feedback["artifact_head"] == identity
    assert feedback["status"] == "recorded"
    assert feedback["submission_evidence"] == "Original verification"
    assert feedback["builder_feedback"] == decision["builder_feedback"]
    assert feedback["builder_feedback"] not in guide
    assert "decision_evidence" not in feedback
    assert decision["evidence"] not in context.read_text()
    assert selector in start_content(context)
    if os.environ.get("TIXOLOGY_TEST_LINKED_INTAKE") == "1":
        linked = json.loads(call(builder, ["claim-next", "--linked-intake"], binding=binding))
        assert linked["intake"]["format"] == "rdf-neighborhood-v1"
        assert linked["intake"]["status"] == 404
        assert linked["context"]["detached_review_feedback"] == feedback
    send(predecessor, "GET", f"{route}/intake", ok=False)
    send(builder, "GET", f"{review}/receipts/decision-safe", ok=False)

    def checked_brief(claim, generation):
        envelope = claim["execution_brief"]
        payload = envelope["payload"]
        wire = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()
        assert sha256(wire).hexdigest() == envelope["sha256"]
        assert payload["generation"] == generation and payload["project"] == PROJECT
        assert payload["task"]["document"]["description"] == "Direct assignment."
        return payload

    direct_ticket = "direct-brief"
    send(1, "POST", "/nodes", {"id": direct_ticket, "path": f"/task/alpha/{direct_ticket}/",
                              "title": "Direct brief", "document": {"description": "Direct assignment."}})
    direct = json.loads(call(2, ["claim", direct_ticket, "--execution-brief"]))
    direct_payload = checked_brief(direct, direct["generation"])
    direct_path = directory / "direct-binding.json"
    save_payload(direct_path, {"project": PROJECT, "ticket": direct_ticket, "origin": origin,
                              "signer": call(2, ["pubkey"]).strip(), "claim": direct["claim_id"],
                              "generation": direct["generation"]})
    readback = json.loads(call(2, ["claim-next", "--execution-brief"], binding=direct_path))
    assert checked_brief(readback, direct["generation"]) == direct_payload
    assert readback["view"] == "bound" and "token" not in readback and "context" not in readback
    changed = json.loads(call(1, ["claim", direct_ticket, "--force", "--execution-brief"]))
    assert direct["generation"] != changed["generation"]
    checked_brief(changed, changed["generation"])
    call(2, ["claim-next", "--execution-brief"], binding=direct_path, ok=False)




if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--pre-upgrade-native", type=Path)
    options = parser.parse_args()
    if options.pre_upgrade_native and (options.host != "native" or options.native is None):
        parser.error("--pre-upgrade-native requires native and --native")
    with TemporaryDirectory(prefix="bound-claim-next-") as directory, ExitStack() as hosts:
        root = Path(directory)
        host = (native(root / "server", executable=options.pre_upgrade_native or options.native)
                if options.host == "native" else worker(root / "server", config=options.worker_config))

        def upgrade():
            hosts.close()
            return hosts.enter_context(native(root / "server", executable=options.native))

        origin = hosts.enter_context(host)
        exercise(origin, root, options.cli.resolve(), upgrade if options.pre_upgrade_native else None)
    print(f"Signed bound claim-next passed on {options.host}")
