"""Qualify attended recovery with a real broker, signed HTTP and a mocked keystore."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from attended_recovery import Recovery, SCRIPT
from run import native, worker
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "crates/native/scripts"))

from slot2_exact_binding import CLI_WRAPPER, PROFILE, proxy
from slot2_exact_claim import BUILDER, OPERATOR, OTHER, SPLIT, signed


@contextmanager
def artifacts():
    fixture = Recovery()
    fixture.setUp()
    try:
        yield fixture
    finally:
        fixture.doCleanups()


def exercise(case, origin, cli, signer, offline, proof_flags):
    root = case.root
    project = "attended"
    ticket_path = "/task/test/"
    task = "/tasks/test"
    detached = task + "/detached-review"

    def send(method, path, body=None, *, actor=1, expect=200):
        return signed(origin, signer, method, f"/projects/{project}{path}",
                      body, actor=actor, expect=expect)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    send("POST", "/nodes", {"id": "test", "path": ticket_path, "title": "Test recovery"}, expect=201)
    for name, owner, actions in (("holder", BUILDER, ["read", "claim", "approve"]),
                                 ("approver", OTHER, ["read", "approve"]),
                                 ("reviewer", SPLIT, ["read", "approve"])):
        send("POST", "/grants", {"id": name, "parent_id": "root-task", "recipient": owner,
                                "branch": ticket_path, "actions": actions, "delegable": False}, expect=201)

    inventory = root / "state/tixology/credentials" / (hashlib.sha256(b"").hexdigest() + ".json")
    inventory.parent.mkdir(parents=True)
    inventory.write_text(json.dumps({"workers": {PROFILE: {
        "origin": origin, "project": project, "public_key": BUILDER, "created": 1, "processes": {},
    }}, "leases": {}}))
    store = root / "mock-keystore"
    store.mkdir(mode=0o700)
    fixture_cli = root / "fixture-tix"
    fixture_cli.write_text(CLI_WRAPPER)
    fixture_cli.chmod(0o700)
    original = root / "original"
    subprocess.run(["git", "clone", "--quiet", "--no-local", case.source, original], check=True)
    subprocess.run(["git", "switch", "--quiet", "--detach", case.base], cwd=original, check=True)
    subprocess.run(["git", "apply", case.patch], cwd=original, check=True)
    contaminated = original / "contamination"
    contaminated.write_text("Retain this file.")
    original_diff = subprocess.check_output(["git", "diff", "--binary", "--full-index"], cwd=original)

    def run(*args, key=2, bound=False, recovery=False, cwd=root):
        env = {**os.environ, "TIX_TEST_SESSION_COMMAND": json.dumps(list(map(str, args))),
               "TIX_TEST_SESSION_KEY": str(key), "TIX_TEST_LEASE_STORE": str(store), "TIX_TEST_CLI": str(cli),
               "TIXOLOGY_ORIGIN": origin, "TIXOLOGY_PROJECT": project, "TIXOLOGY_PROFILE": PROFILE,
               "TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE": "1", "TIXOLOGY_RECOVERY_BUDGET_MS": "0"}
        if bound:
            env["TIXOLOGY_TURN_BINDING"] = str(case.binding)
        if recovery:
            env["TIX_TEST_ATTENDED_RECOVERY"] = "1"
        result = subprocess.run([cli, "--exact", "session::tests::isolated_exact_claim_session", "--quiet", "--nocapture"],
                                cwd=cwd, env=env, capture_output=True, text=True, timeout=45)
        return result.returncode, result.stdout.removeprefix("\nrunning 1 test\n"), result.stderr

    code, claim, stderr = run(fixture_cli, "claim-next", "--turn-binding", case.binding, "--lease-seconds", "900")
    assert code == 0, stderr
    work = json.loads(claim)
    assert "token" not in work and len(list(store.iterdir())) == 1
    binding_bytes = case.binding.read_bytes()
    bound = json.loads(binding_bytes)
    provider = root / "agy"
    provider.write_text("#!/usr/bin/env python3\nimport os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n")
    provider.chmod(0o700)
    host = ["/usr/bin/env", f"TIXOLOGY_TURN_BINARY={fixture_cli}", sys.executable,
            SCRIPT.with_name("agent-launch.py"), "--expected-signer", BUILDER, "--", provider]
    code, _, stderr = run(*host, bound=True, cwd=original)
    assert code == 137, stderr
    receipt_file = case.binding.with_suffix(".json.exit.json")
    previous_exit = receipt_file.read_bytes()
    assert json.loads(previous_exit)["exit_status"] == 137
    assert send("GET", task + "/status")["status"] == "claimed"

    report = json.loads(case.invoke(changes=proof_flags | {"revision": work["revision"]}).stdout)
    assert report["owner"] == BUILDER and report["generation"] == bound["generation"]
    approval_request = {k: v for k, v in report.items() if k not in ("origin", "project", "task_id", "evidence")}
    approval_request.update(operation_id="approved-recovery", approval="Verified the exact recovered artifact and attendance.")
    arguments = {
        "binding": case.binding, "checkout": case.source, "archive": case.archive, "saved-diff": case.patch,
        "head": case.head, "base": case.base, "preservation": case.preserved, "path": ticket_path,
        "revision": work["revision"], "attendee": "fixture original owner",
        "review-evidence": "Independent review of the fixture head", "approval": "approved-recovery",
    } | proof_flags

    def submit(*, key=2, **overrides):
        flags = [arg for name, value in (arguments | overrides).items() for arg in ("--" + name, value)]
        return run("/usr/bin/env", f"TIXOLOGY_TURN_BINARY={fixture_cli}", sys.executable, SCRIPT, "submit",
                   *flags, key=key, bound=(key == 2), recovery=(key == 2))

    journal = case.binding.with_suffix(".json.attended-recovery")
    code, _, stderr = submit()
    assert code and "tix request failed" in stderr, stderr
    assert not journal.exists() and len(list(store.iterdir())) == 1
    send("POST", detached + "/recovery-approval",
         approval_request | {"operation_id": "stale-generation", "generation": "0" * 64}, actor=3, expect=409)
    send("POST", detached + "/recovery-approval", approval_request, actor=2, expect=403)
    approval = send("POST", detached + "/recovery-approval", approval_request, actor=3)

    code, _, stderr = submit(key=3)
    assert code and "original claim owner" in stderr, stderr
    code, _, stderr = submit(attendee="different attendee")
    assert code and "does not match the exact artifact and attendance" in stderr, stderr
    if proof_flags:
        alternate_landing = case.git("commit-tree", "HEAD^{tree}", "-p", case.product_base,
                                     "-m", "Unapproved squash").decode().strip()
        code, _, stderr = submit(landed=alternate_landing)
        assert code and "does not match the exact artifact and attendance" in stderr, stderr
    assert not journal.exists() and send("GET", task + "/status")["status"] == "claimed"
    offline.touch()
    code, _, stderr = submit()
    assert code and "did not acknowledge detached handoff" in stderr, stderr
    assert journal.is_file() and send("GET", task + "/status")["status"] == "awaiting_review"
    # The server committed while the transport dropped its response. The
    # first broker did not retire the lease without a verified receipt.
    assert len(list(store.iterdir())) == 1
    retained = journal.read_bytes()
    assert json.loads(retained)["payload"]["evidence"] == report["evidence"]
    offline.unlink()
    code, output, stderr = submit()
    assert code == 0, stderr
    release = json.loads(output)
    assert not list(store.iterdir())
    assert journal.read_bytes() == retained
    operation = release["operation_id"]
    assert release["recovery_approval"] == approval and release["artifact_head"] == case.head
    assert send("GET", detached + f"/receipts/{operation}", actor=2) == release
    assert [row["handoff_operation_id"] for row in send("GET", "/tasks/detached-review/queue", actor=4)["reviews"]] == [operation]
    target = {"handoff_operation_id": operation}
    review = send("POST", detached + "/acquire", target | {"operation_id": "acquire", "lease_seconds": 900}, actor=4)
    close = target | {"operation_id": "close", "artifact_head": case.head,
                      "merge_commit": proof_flags.get("landed", case.head),
                      "evidence": "Operations verified the reviewed tree."}
    send("POST", detached + "/closeout", close, expect=409)
    send("POST", detached + "/decision", target | {"operation_id": "decision",
         "review_generation": review["review_generation"], "decision": "accepted",
         "evidence": "Exact independently verified checkpoint."}, actor=4)
    closing = send("POST", detached + "/closeout", close)
    assert closing["state"] == "completed" and closing["reviewer"] == SPLIT
    assert closing["artifact_head"] == case.head and closing["merge_commit"] == close["merge_commit"]
    code, output, stderr = submit()
    assert code == 0 and json.loads(output) == release, stderr
    assert case.binding.read_bytes() == binding_bytes and receipt_file.read_bytes() == previous_exit
    assert send("GET", task + "/turns")["updates"] == []
    assert subprocess.check_output(["git", "diff", "--binary", "--full-index"], cwd=original) == original_diff
    assert contaminated.read_text() == "Retain this file."


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--cli-test", type=Path, required=True)
    parser.add_argument("--signer", type=Path, required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    options = parser.parse_args()
    for name in list(os.environ):
        if name.startswith(("TIXOLOGY_", "TIX_TEST_")):
            del os.environ[name]
    for landed in (False, True):
        qualify(options, landed)
    print(f"Attended recovery passed on {options.host} in both checkpoint modes")


def qualify(options, landed):
    with artifacts() as fixture:
        proof_flags = fixture.landed_derivative() if landed else {}
        root = fixture.root
        os.environ.update(XDG_CONFIG_HOME=str(root / "config"), XDG_STATE_HOME=str(root / "state"),
                          CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"),
                          CLOUDFLARE_CF_FETCH_ENABLED="false", PYTHONDONTWRITEBYTECODE="1")
        offline = root / "lose-submit-response"

        def drop_response(method, path, status):
            return (offline.exists() and status == 200
                    and ((method == "POST" and path.endswith("/detached-review/submit"))
                         or (method == "GET" and "/detached-review/receipts/" in path
                             and "/receipts/by-claim?" not in path)))

        with proxy(drop_response=drop_response) as (server, origin):
            host = (native(root / "server", executable=options.native, advertised_origin=origin)
                    if options.host == "native" else worker(root / "server", config=options.worker_config,
                                                             advertised_origin=origin))
            with host as server.upstream:
                exercise(fixture, origin, options.cli_test.resolve(), options.signer.resolve(), offline, proof_flags)


if __name__ == "__main__":
    main()
