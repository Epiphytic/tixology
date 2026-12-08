"""Run the Beads worker with a disposable tracker and signed local Tix hosts."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic

from run import native, worker

SCRIPT = Path(__file__).resolve().parents[1] / "integrations/beads-sync/sync.py"
PROJECT = "-beads-sync-test"


def exercise(origin, root, cli):
    tracker = root / "tracker"
    tracker.mkdir()
    bindir = root / "bin"
    bindir.mkdir()
    (bindir / "tix").symlink_to(cli)
    env = {name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")}
    env.update(PATH=f'{bindir}:{env["PATH"]}', XDG_CONFIG_HOME=str(root / "config"),
               XDG_STATE_HOME=str(root / "state"))

    def command(args, *, actor=1, body=None, cwd=root, expect=0):
        result = subprocess.run(
            args, cwd=cwd, env={**env, "TIXOLOGY_SECRET_KEY": f"{actor:064x}"},
            input=json.dumps(body) if body is not None else "", text=True, capture_output=True,
            timeout=45,
        )
        assert result.returncode == expect, (args[:3], result.stderr)
        return result.stdout

    def tix(*args, actor=1, body=None):
        return command(["tix", "--origin", origin, f"--project={PROJECT}", *args], actor=actor, body=body)

    def request(method, path, body):
        return json.loads(tix("request", method, path, "--json", "-", body=body))

    def bd(*args):
        return command(["bd", *args], cwd=tracker)

    command(["git", "init", "-q"], cwd=tracker)
    bd("init", "--prefix", "qa", "--skip-hooks", "--skip-agents", "--non-interactive")
    bd("--sandbox", "--json", "create", "--id=qa-imported,legacy", "--title=Imported issue")
    operator, reader = (tix("pubkey", actor=actor).strip() for actor in (1, 2))
    request("POST", "/bootstrap", {"recipient": operator})
    request("POST", "/grants", {
        "id": "mirror-reader", "parent_id": "root-task", "recipient": reader,
        "branch": "/task/sync/", "actions": ["read"],
    })
    config = root / "mirror.json"

    def sync(mode, expect=0):
        result = command([sys.executable, SCRIPT, "--config", config, mode], actor=2, expect=expect)
        return json.loads(result) if result else None

    def issues():
        return {issue["id"]: issue for issue in json.loads(bd("--sandbox", "--json", "list", "--all"))}

    request("POST", "/imports", {
        "destination": "/task/sync/imported/", "source": "tracker", "format": "beads",
        "content": json.dumps({"id": "qa-imported,legacy", "title": "Title from import", "status": "open"}),
    })
    request("POST", "/nodes", {"id": "-native", "path": "/task/sync/-native/", "title": "Initial title",
                              "document": {"private": "excluded-document-sentinel"}})
    request("POST", "/nodes", {"id": "outside", "path": "/task/other/", "title": "Outside scope"})
    assert sync("--once") is None
    config.write_text('{"enabled":false}')
    assert sync("--once") is None
    assert issues()["qa-imported,legacy"]["title"] == "Imported issue"
    assert len(issues()) == 1

    config.write_text(json.dumps({
        "enabled": True, "origin": origin, "project": PROJECT, "scope": "/task/sync/",
        "tracker": str(tracker), "prefix": "qa",
    }))
    unavailable = tracker / "unavailable"
    (tracker / ".beads").rename(unavailable)
    assert sync("--once", expect=1)["failed"] == 2
    unavailable.rename(tracker / ".beads")
    assert sync("--check", expect=1)["pending"] == 2
    assert sync("--once")["updated"] == 2
    first = issues()
    native_id, = first.keys() - {"qa-imported,legacy"}
    assert first[native_id]["title"] == "Initial title"
    assert first["qa-imported,legacy"]["title"] == "Title from import"

    # Commit through a different signer from the read-only worker.
    request("PUT", "/nodes/-native", {"expected_version": 1, "title": "Revised title"})
    claim = request("POST", "/tasks/-native/claim", {"lease_seconds": 60})
    request("POST", "/tasks/-native/complete", {"token": claim["token"]})
    bd("--sandbox", "update", "--title=Independent edit", "--notes=Keep these notes", native_id)
    assert sync("--check", expect=1)["pending"] == 1
    assert sync("--once")["updated"] == 1
    assert sync("--once")["current"] == 2
    final = issues()
    assert final.keys() == first.keys()
    assert final[native_id]["title"] == "Revised title"
    assert final[native_id]["status"] == "closed"
    assert final[native_id]["notes"] == "Keep these notes"
    assert "excluded-document-sentinel" not in json.dumps(final)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", default=shutil.which("tix"))
    parser.add_argument("--host", choices=("native", "worker", "both"), default="both")
    parser.add_argument("--native-binary", type=Path)
    options = parser.parse_args()
    hosts = {"native": native, "worker": worker}
    for name, host in hosts.items():
        if options.host not in (name, "both"):
            continue
        started = monotonic()
        extra = {"executable": options.native_binary.resolve()} if name == "native" and options.native_binary else {}
        with TemporaryDirectory(prefix="tix-beads-sync-") as directory:
            with host(directory, **extra) as origin:
                exercise(origin, Path(directory), Path(options.cli).resolve())
        print(f"{name}: two in-scope issues and one out-of-scope task, {monotonic() - started:.2f} seconds")


if __name__ == "__main__":
    main()
