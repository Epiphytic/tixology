"""Exercise fresh and bound claim-next using distinct signed worker scopes."""

import argparse
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from run import native, worker

PROJECT = "bound-claim-next"


def exercise(origin, directory, cli):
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
        "protocols": ["bound-claim-next-v1"],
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    options = parser.parse_args()
    with TemporaryDirectory(prefix="bound-claim-next-") as directory:
        root = Path(directory)
        host = (native(root / "server", executable=options.native) if options.host == "native"
                else worker(root / "server", config=options.worker_config))
        with host as origin:
            exercise(origin, root, options.cli.resolve())
    print(f"Signed bound claim-next passed on {options.host}")
