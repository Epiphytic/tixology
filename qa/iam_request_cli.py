"""Exercise join and approval with disposable D-Bus Secret Service and SQLite."""
import http.client
from contextlib import closing
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

from run import native
from signing import OPERATOR, authorize

COLD = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"


def exercise(root, binaries):
    with native(root / "db", executable=binaries / "tixology-native", cold_root=COLD) as origin:
        def issue(route, body, actor=1, expected=200):
            route = "/v1/deployment/" + route
            raw = json.dumps(body, separators=(",", ":")).encode()
            token = authorize(binaries / "tixology-sign", origin, "POST", route, raw, f"{actor:064x}")
            with closing(http.client.HTTPConnection(urlsplit(origin).netloc, timeout=10)) as conn:
                conn.request("POST", route, raw, {"Authorization": token, "Content-Type": "application/json"})
                response = conn.getresponse()
                assert response.status == expected, (route, response.status)
                return json.loads(response.read())

        def cli(*args):
            result = subprocess.run([binaries / "tix", *args], cwd=root, capture_output=True, timeout=20)
            assert not result.returncode, (args[0], result.returncode)
            return json.loads(result.stdout)

        issue("epochs", {"id": "working", "recipient": OPERATOR}, actor=3, expected=201)
        for index, outcome in enumerate(["cancelled", "denied", "approved_unverified", "approved"]):
            state = root / f"{index}.state"
            command = ["--origin", origin, "--project", "fixture", "--profile", "guest",
                       *(["join"] if index == 0 else ["access", "request", "--elevation"]),
                       "--state", state, "--scope", "/task/", "--permission", "read",
                       "--reason", "Qualification"]
            redirected = subprocess.run([binaries / "tix", *command], cwd=root, capture_output=True,
                                        stdin=subprocess.DEVNULL, timeout=20, check=True)
            assert b"same state file" in redirected.stderr and b"--handoff-file" in redirected.stderr
            request_id = json.loads(redirected.stdout)["request_id"]
            for attempt in range(2):
                private = root / f"{index}-{attempt}.handoff"
                receipt = cli(*command, "--handoff-file", private)
                handoff = json.loads(private.read_bytes())
                assert private.stat().st_mode & 0o777 == 0o600
                assert state.stat().st_mode & 0o777 == 0o600
                assert handoff["qr"] and handoff["approval_url"].startswith(origin + "/")
                assert handoff["code"] not in json.dumps(receipt) + state.read_text()
                assert receipt["state"] == "pending" and not receipt["access_verified"]
                assert request_id == receipt["request_id"]
                for secret in [handoff["code"], handoff["approval_url"].split("#access=")[1]]:
                    assert secret.encode() not in redirected.stdout + redirected.stderr
            if outcome == "cancelled":
                assert cli("access", "cancel", "--state", state)["state"] == outcome
            else:
                proof = {"kind": "code", "value": handoff["code"]}
                scope = "/task/narrow/" if outcome == "approved_unverified" else "/task/"
                proposal = {"parent_id": "working", "scope": scope, "permissions": ["read"],
                            "expires_at": int(time.time()) + 300, "delegable": False}
                payload = {"proof": proof, "proposal": proposal}
                preview = issue("requests/preview", payload)
                decision = issue("requests/decisions", {
                    **payload, "review_digest": preview["review_digest"],
                    "decision": "denied" if outcome == "denied" else "approved",
                    "operation_id": f"op-{index}",
                }, expected=201)
            status = cli("access", "status", "--state", state)
            assert status["state"] == outcome, status["state"]
            assert status["access_verified"] == (outcome == "approved")
            if outcome == "approved":
                assert cli("access", "wait", "--state", state, "--timeout-seconds", "5")["access_verified"]
                issue("grants/" + decision["grant"]["id"] + "/revoke", {}, actor=3)
                assert not cli("access", "status", "--state", state)["access_verified"]
            print(outcome, "passed", flush=True)


if __name__ == "__main__":
    if (sys.platform != "linux" or not os.environ.get("DBUS_SESSION_BUS_ADDRESS")
            or os.environ.get("TIX_QA_PRIVATE_SESSION") != "1"):
        raise SystemExit("use a disposable Secret Service inside the isolated Linux CI guest")
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp), Path(os.environ["IAM_BIN"]).resolve())
