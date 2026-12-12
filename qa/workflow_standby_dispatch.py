"""Exercise the standby listener with the real signed stage CLI and disposable hosts."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

from workflow_build_dispatch_preview import BUILD, artifact, start_body, commit_body
from workflow_dispatch import PROJECT, request, seed, policy, enroll, native, worker

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"))
import role_standby as standby


def exercise(origin, root, cli, signer):
    api = request(origin, signer)
    seed(api)
    policy(api)
    task, revision, grant, _ = enroll(api, "current")
    (root / "tix").symlink_to(cli)
    env = dict(PATH=f"{root}:{os.environ['PATH']}", HOME=str(root),
               TIXOLOGY_PROJECT=PROJECT.rsplit("/", 1)[-1], TIXOLOGY_ORIGIN=origin,
               TIXOLOGY_SECRET_KEY=f"{3:064x}", XDG_CONFIG_HOME=str(root / "config"),
               XDG_STATE_HOME=str(root / "state"))
    assert Path(shutil.which("tix", path=env["PATH"])).samefile(cli), "unexpected standby CLI"
    plan = dict(phase="release", age_seconds=60)
    entry = dict(stage="build", signer=subprocess.check_output(
        [cli, "pubkey"], text=True, env=env, cwd=root).strip())
    with patch.dict(os.environ, env, clear=True), patch.object(standby, "invoke", return_value=7) as host:
        standby.cycle(plan, entry, False, root)
        assert host.call_count == 1, host.call_count
        path = root / (entry["signer"] + ".claim")
        original = json.loads(path.read_text())
        standby.cycle(plan, entry, False, root)
        assert host.call_count == 1
        path.unlink()
        standby.cycle(plan, entry, False, root)
        assert host.call_count == 2
        assert original["event_id"] == json.loads(path.read_text())["event_id"]
        leases = standby.read("ready", "--phase", "release", "--stage", "build")["live"]
        assert len(leases) == 1 and leases[0]["event_id"] == original["event_id"]

        repair, = standby.read("request", "GET", f"/tasks/{task}/workflow/dispatch-repair")["repairs"]
        assert repair["reason"] == "worker_exited" and repair["actor"] == entry["signer"]
        assert repair["lease_event_id"] == original["event_id"]
        lease = leases[0]
        attempt = f"/tasks/{task}/workflow/attempts/1"
        digest = original["workflow_digest"]
        start = start_body(digest, revision, grant, lease, "start")
        start.update(expected_state=BUILD + "claimed", expected_sequence=4)
        started = standby.read("request", "POST", attempt + "/start", "--json", "-", body=start)
        submit = commit_body(digest, revision, grant, lease, artifact(1), "commit")
        submit.update(expected_state=BUILD + "in-progress", expected_sequence=5,
                      lease_event_id=lease["event_id"], start_event_id=started["event_id"])
        receipt = standby.read("request", "POST", attempt + "/events", "--json", "-", body=submit)
        assert receipt == standby.read("request", "POST", attempt + "/events", "--json", "-", body=submit)
        assert standby.inspect_claim(original) == "exited_with_artifact"
        standby.cycle(plan, entry, False, root)
        assert not path.exists() and host.call_count == 2
        assert not standby.read("ready", "--phase", "release", "--stage", "build")["tasks"]
        empty = standby.read("claim-next", "--phase", "release", "--stage", "build",
                             "--lease-seconds", "300")
        assert empty == {"task_id": None, "lease": None}, empty
        assert standby.cycle(plan, entry, False, root)
        assert not path.exists() and host.call_count == 2


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("native-bin", "worker-config", "cli", "signer"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    for backend, options in [(native, dict(executable=args.native_bin.resolve(strict=True))),
                             (worker, dict(config=args.worker_config.resolve(strict=True)))]:
        with TemporaryDirectory(prefix="standby-dispatch-") as tmp:
            root = Path(tmp)
            with backend(root / "state-db", **options) as origin:
                exercise(origin, root, args.cli.resolve(strict=True), args.signer.resolve(strict=True))
