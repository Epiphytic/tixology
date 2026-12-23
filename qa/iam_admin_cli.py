"""Run both access clients against a disposable server and a private Linux keyring.

In the offline Linux CI guest after building tix and tixology-native, run from
the repository root with IAM_BIN pointing at their common output directory.

    export HOME="$(mktemp -d)"
    export XDG_RUNTIME_DIR="$HOME/run" PYTHONPATH=crates/native/scripts
    mkdir -m700 "$XDG_RUNTIME_DIR"
    dbus-run-session -- sh -ec '
      printf disposable | gnome-keyring-daemon --unlock --components=secrets >/dev/null
      TIX_QA_PRIVATE_SESSION=1 python3 -B qa/iam_admin_cli.py
    '

Destroy the isolated guest and its temporary home after the test.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from run import native


def exercise(root, binaries):
    def command(profile, *args, data="", rejected=False, project="fixture"):
        source = ["--identity-file", profile] if isinstance(profile, Path) else ["--profile", profile]
        process = subprocess.run(
            [binaries / "tix", *source, "--origin", origin,
             "--project", project, *args],
            input=data, text=True, cwd=root, capture_output=True, timeout=15,
        )
        output = process.stdout + process.stderr
        if args[:2] in (("access", "inspect"), ("access", "pending")):
            assert "\u202e" not in output and "\u009b" not in output
        assert not any(secret in output for secret in protected)
        assert (process.returncode != 0) == rejected, (args[:2], process.returncode, process.stderr[:180])
        return None if rejected else json.loads(process.stdout)

    def admin(action, *args, **kwargs):
        return command("reviewer", "access", action, *args, **kwargs)

    origin = "http://localhost:1"
    protected = []
    cold = command("cold", "signup")["public_key"]
    reviewer = command("reviewer", "signup")["public_key"]
    with native(root / "db", executable=binaries / "tixology-native", cold_root=cold) as origin:
        command("cold", "authority", "epoch", "working", reviewer)
        state = root / "request"
        handoff = root / "proof"
        receipt = command("guest", "join", "--state", state, "--handoff-file", handoff,
                          "--scope", "/task/", "--permission", "read", "--reason", "Qualification\u202e\u009b")
        private = json.loads(handoff.read_text())
        protected.extend([private["approval_url"], private["code"], private["approval_url"].split("#access=")[1]])
        request_id = receipt["request_id"]
        assert request_id in json.dumps(admin("pending"))
        command("reviewer", "session", "run", "--", binaries / "tix",
                "--origin", origin, "--project", "fixture", "access", "pending", rejected=True)
        pointer = root / "reviewer.json"
        pointer.write_text(json.dumps({"profile": "reviewer", "public_key": reviewer}))
        pointer.chmod(0o600)
        assert request_id in json.dumps(command(pointer, "access", "pending"))
        pointer.write_text(json.dumps({"profile": "reviewer", "public_key": cold}))
        command(pointer, "access", "pending", rejected=True)
        proof = ["--proof-stdin"]
        proposal = ["--parent", "working", "--scope", "/task/", "--permission", "read",
                    "--expires-at", str(int(time.time()) + 300)]
        for value in [private["approval_url"].replace(origin, "https://invalid.example"), "ambiguous"]:
            admin("inspect", *proof, data=value + "\n", rejected=True)
        command("guest", "access", "inspect", *proof, data=request_id + "\n", rejected=True)
        assert request_id in json.dumps(admin("inspect", *proof, data=request_id + "\n"))
        for value in [private["approval_url"], private["code"], request_id]:
            preview = admin("inspect", *proof, *proposal, data=value + "\n")
            assert request_id in json.dumps(preview)
            assert "Qualification" in json.dumps(preview)
        confirmation = ["--confirm-digest", preview["review_digest"], "--operation-id", "decision-1"]
        admin("approve", *proof, *proposal, "--confirm-digest", "0" * 64,
              "--operation-id", "stale", data=request_id + "\n", rejected=True)
        assert command("guest", "access", "status", "--state", state)["state"] == "pending"
        admin("approve", *proof, *proposal, *confirmation, data=request_id + "\n",
              project="other", rejected=True)
        decision = admin("approve", *proof, *proposal, *confirmation, data=request_id + "\n")
        replay = admin("approve", *proof, *proposal, *confirmation, data=request_id + "\n")
        assert decision == replay
        admin("approve", *proof, *proposal, *confirmation, data=request_id + "\n",
              project="other", rejected=True)
        assert command("guest", "access", "status", "--state", state)["access_verified"]
        assert decision["grant"]["id"] in json.dumps(admin("list"))

        def change(*args, profile="reviewer"):
            summary = command(profile, "access", *args, "--preview")
            command(profile, "access", *args, "--confirm-digest", "0" * 64, rejected=True)
            command(profile, "access", *args, "--confirm-digest", summary["review_digest"])

        change("revoke", decision["grant"]["id"])
        assert not command("guest", "access", "status", "--state", state)["access_verified"]
        denied = root / "denial"
        request_id = command("guest", "access", "request", "--elevation", "--state", denied,
                             "--handoff-file", root / "denial-proof", "--scope", "/task/",
                             "--permission", "read", "--reason", "Temporary")["request_id"]
        review = admin("inspect", *proof, *proposal, data=request_id + "\n")
        deny = [*proof, *proposal, "--operation-id", "decision-2", "--confirm-digest", review["review_digest"]]
        denial = admin("deny", *deny, data=request_id + "\n")
        assert denial == admin("deny", *deny, data=request_id + "\n")
        assert command("guest", "access", "status", "--state", denied)["state"] == "denied"

        recipient = command("worker", "signup")["public_key"]
        change("grant", "--id", "short", "--recipient", recipient, *proposal)
        assert "short" in [g["id"] for g in admin("list")["grants"]]
        command("worker", "access", "revoke", "working", "--preview", rejected=True)
        change("revoke", "short")
        assert "short" not in [g["id"] for g in admin("list")["grants"]]
        admin("grant", "--id", "second", "--parent", "working", "--recipient", recipient,
              "--deployment-superuser", "--preview", rejected=True)
        change("grant", "--id", "first", "--recipient", reviewer,
               "--deployment-superuser", profile="cold")
        change("grant", "--id", "second", "--parent", "first",
               "--recipient", recipient, "--deployment-superuser")
        change("revoke", "second")
        print("approval, denial, scoped grants, superuser delegation and revocation verified")


if __name__ == "__main__":
    if (sys.platform != "linux" or not os.environ.get("DBUS_SESSION_BUS_ADDRESS")
            or os.environ.get("TIX_QA_PRIVATE_SESSION") != "1"):
        raise SystemExit("requires isolated guest with a disposable Secret Service")
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp), Path(os.environ["IAM_BIN"]).resolve())
