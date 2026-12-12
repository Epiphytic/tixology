"""Check proposal listener recovery with real signed CLI processes on disposable hosts."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from run import ROOT, native, worker

sys.path.insert(0, str(ROOT / "integrations/agent-turn/scripts"))
import role_standby
from unittest.mock import patch

BINDING = {"destination": "/spec/trial/", "source": "example"}


def exercise(cli, origin, root):
    (root / "tix").symlink_to(cli)

    def command(actor, *args):
        env = dict(PATH=f"{root}:{os.environ['PATH']}", HOME=str(root),
                   TIXOLOGY_PROJECT="standby", TIXOLOGY_ORIGIN=origin,
                   TIXOLOGY_SECRET_KEY=f"{actor:064x}",
                   XDG_CONFIG_HOME=str(root / f"config-{actor}"),
                   XDG_STATE_HOME=str(root / f"state-{actor}"))
        assert Path(shutil.which("tix", path=env["PATH"])).samefile(cli), "unexpected proposal CLI"
        return [cli, *args], env

    def call(actor, *args, data=None, raw=False):
        argv, env = command(actor, *args)
        result = subprocess.run(argv, cwd=root, env=env, input=json.dumps(data) if data else None,
                                text=True, capture_output=True, timeout=20)
        assert result.returncode == 0, (args, result.stderr[:200])
        return result.stdout.strip() if raw else json.loads(result.stdout)

    def queue():
        argv, env = command(3)
        env["PYTHONPATH"] = str(ROOT / "integrations/agent-turn/scripts")
        return set(json.loads(subprocess.check_output(
            [sys.executable, "-B", "-c",
             "import json,role_standby; print(json.dumps(list(role_standby.proposals())))"],
            text=True, env=env, cwd=root, timeout=15)))

    def graph():
        return call(3, "export", "turtle", "-", data=dict(BINDING, mode="import"), raw=True)

    def offer(name):
        return call(2, "suggest", "-", data={
            "kind": "ontology_edit",
            "edits": [dict(BINDING, expected_version=1, content=f"<urn:trial> <urn:p> <urn:{name}> .")],
        })["id"]

    call(1, "bootstrap")
    reviewer = call(3, "pubkey", raw=True)
    for actor, action in ((2, "suggest"), (3, "approve")):
        call(1, "delegate", "-", data={
            "id": f"trial-{action}", "recipient": call(actor, "pubkey", raw=True),
            "branch": BINDING["destination"], "actions": ["read", action],
            "parent_id": "root-spec", "delegable": False,
        })
    call(1, "request", "POST", "/imports", "--json", "-", data=dict(
        BINDING, format="turtle", content="<urn:trial> <urn:p> <urn:initial> ."))
    before = graph()
    argv, env = command(3, "approvals", "list", "--wait")
    with subprocess.Popen(argv, cwd=root, env=env, stdout=subprocess.PIPE) as listener:
        try:
            time.sleep(.4)
            assert listener.poll() is None
        finally:
            listener.terminate()
            listener.wait(timeout=5)
    with ThreadPoolExecutor(3) as pool:
        accepted, rejected, stale = pool.map(offer, ("accepted", "rejected", "stale"))
    assert queue() == {accepted, rejected, stale}
    assert {p["id"] for p in call(3, "approvals", "list", "--wait")["proposals"]} == queue()
    # Use the signed backlog order. Only the model's choice is deterministic.
    order = [p["id"] for p in call(3, "approvals", "list")["proposals"]]
    rejected, accepted, stale = order
    decisions = []
    def decide(stage, proposal, context):
        assert stage == "proposal" and context == {"proposal": proposal}
        assert proposal == order[len(decisions)]
        previous = graph()
        call(3, "reject" if proposal == rejected else "approve", proposal)
        current = graph()
        if proposal == accepted:
            assert current != before and "urn:initial" not in current
        else:
            assert previous == current
        decisions.append(proposal)
        return 0

    _, env = command(3)
    entry = dict(stage="proposal", signer=reviewer)
    with patch.dict(os.environ, env, clear=True), patch.object(role_standby, "invoke", decide):
        role_standby.cycle({}, entry, False, root)
        role_standby.cycle({}, entry, False, root)
    assert decisions == order and not queue() and not list(root.glob("*.pending"))
    for proposal, expected in [(accepted, "approved"), (rejected, "rejected"), (stale, "stale")]:
        outcome = call(3, "approvals", "show", proposal)
        assert outcome["reviewer"] == reviewer and outcome["outcome"] == expected, outcome["outcome"]
        assert outcome == call(3, "approvals", "show", proposal)
    print("Verified three concurrent proposals, disconnect, independent decisions and graph readback.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--host", choices=("native", "workerd", "both"), default="both")
    args = parser.parse_args()
    for name, host in (("native", native), ("workerd", worker)):
        if args.host in (name, "both"):
            with TemporaryDirectory(prefix="tix-standby-") as tmp:
                with host(Path(tmp) / "host") as url:
                    exercise(args.cli.resolve(), url, Path(tmp))
