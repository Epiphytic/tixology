# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1"]
# ///
"""Publish disposable scoped CI logs and qualify signed receipt admission in workerd."""
from base64 import b64decode, b64encode
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
import json
import os
import subprocess
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory
from time import perf_counter, time

from coincurve import PrivateKey
from run import ROOT, cargo_target, worker

sys.path.insert(0, str(ROOT / "crates/native/scripts"))
sys.path.insert(0, str(ROOT / "docs/checks"))
from signing import OPERATOR, build_signer
from ticket_ci_hosts import ci_claim, npub
from workflow_rework_profile import signed

from vectors import canonical, seal


def exercise(origin, signer, assignment_signer, restart):
    project = "ci-fixture"
    listener_key = PrivateKey.from_int(2)
    listener = listener_key.public_key_xonly.format().hex()

    def send(method, path, body=None, **options):
        return signed(origin, signer, method, f"/projects/{project}{path}", body, **options)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    send("POST", "/nodes", {"id": "ticket", "path": "/task/ticket/", "title": "Receipt test"}, expect=201)
    lease = send("POST", "/tasks/ticket/claim", {"lease_seconds": 120})
    policy = "c" * 64
    devcontainer = {"repository": "example/image", "commit": "d" * 40, "platform": "fixture", "version": "1"}
    image = "sha256:" + "e" * 64
    execution = {"devcontainer": devcontainer, "image": image, "error_tail_limit": 10, "approval": "9" * 64}
    check = {"check_id": "check", "version": "1", "kind": "command", "argv": ["fixture"]}
    approved = send("POST", "/ci/plans", {
        "repository": "example/code", "head": "a" * 40, "tree": "b" * 40, "policy_sha256": policy,
        "execution_sha256": "d" * 64, "execution": execution, "checks": [check],
    })
    request_route = "/tasks/ticket/ci/requests"
    request = send("POST", request_route, {
        "revision": 1, "plan_sha256": approved["plan_sha256"], "check_ids": ["check"],
    })
    detail = request_route + "/" + request["request_id"]
    retention = 600
    send("POST", "/ci/listeners", {
        "id": "fixture-listener", "principal": listener, "npub": npub(listener),
        "issuer_principal": OPERATOR, "issuer_npub": npub(OPERATOR), "audience": "fixture-host",
        "capacity": 1, "generation": 1, "archive_retention_seconds": retention, "lease_seconds": 60,
        "bindings": [{"project": project, "policy_sha256": policy, "check": "check",
                      "platform": "fixture", "image": image}],
    })

    def receipt(complete, chunks, failed=False):
        nonlocal origin
        offer = send("POST", "/ci/ready", {"listener": "fixture-listener", "generation": 1}, actor=2)
        assignment = offer["assignment"]
        run = assignment["run"]
        send("POST", "/ci/claim", ci_claim(assignment, assignment_signer, listener), actor=2)
        send("POST", "/ci/update", {"run_id": run, "state": "running", "generation": 1}, actor=2)
        def upload(action, actor=2, expect=200):
            return send("POST", "/ci/log", {"run_id": run, "generation": 1, **action}, actor=actor, expect=expect)

        first = {"action": "append", "position": 0, "stream": "stdout", "data": b64encode(b"ordinary test output\n" * 243).decode()}
        upload(first, actor=3, expect=403)
        upload({**first, "generation": 2}, expect=409)
        upload({**first, "run_id": "f" * 64}, expect=403)
        upload({**first, "position": 1}, expect=409)
        assert upload(first) == {"next_position": 1}
        if not complete:
            origin = restart()
        assert upload(first) == {"next_position": 1}
        upload({**first, "stream": "tool"}, expect=409)
        for index in range(1, chunks):
            assert upload({**first, "position": index}) == {"next_position": index + 1}
        tail = {"action": "append", "position": chunks, "stream": "stderr", "data": b64encode(b"error fixture tail\n").decode()}
        upload(tail)
        finish = {"action": "finish", "chunks": chunks + 1, "complete": complete}
        archive = upload(finish)
        assert archive == upload(finish)
        upload({**finish, "complete": not complete}, expect=409)
        upload(tail, expect=409)
        digest = archive["archive"]["sha256"]
        name = archive["archive"]["manifest"]
        assert archive["error_tail"] == ["error fixture tail"]
        assert archive["truncated"] is False

        def utc(seconds):
            return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        outcome = "failed" if failed else "passed" if complete else "infrastructure_error"
        predicate = {key: value for key, value in request.items() if key not in ("checks", "state", "version")}
        predicate.update(
            request_sha256=assignment["request_sha256"], check=check, run_id=run, attempt=offer["attempt"],
            listener=npub(listener), generation=1, container="fixture", image=image, devcontainer=devcontainer,
            started_at=utc(assignment["issued_at"] // 1000), stopped_at=utc(int(time())),
            exit_code=int(failed), signal=None, result_code=outcome, error_tail=["error fixture tail"],
            truncated=False, summary="Fixture check", review=None,
            archive={"manifest": name, "sha256": digest, "complete": complete},
        )

        def submission(value, signer_key=listener_key, key_version=1):
            statement = {"_type": "https://in-toto.io/Statement/v1",
                         "predicateType": "https://tixology.org/check/v1",
                         "subject": [{"name": value["archive"]["manifest"], "digest": {"sha256": value["archive"]["sha256"]}}],
                         "predicate": value}
            return {"run_id": run, "archive_key_version": key_version,
                    "envelope": canonical(seal(statement, signer_key)).decode()}

        exact = submission(predicate)
        send("POST", "/ci/receipts", exact, actor=3, expect=403)
        send("POST", "/ci/receipts", submission(predicate, PrivateKey.from_int(1)), actor=2, expect=400)
        send("POST", "/ci/receipts", submission({**predicate, "generation": 2}), actor=2, expect=400)
        send("POST", "/ci/receipts", submission(predicate, key_version=2), actor=2, expect=503)
        send("POST", "/ci/receipts", submission({**predicate, "error_tail": ["invented"]}), actor=2, expect=400)
        missing = {**predicate, "archive": {**predicate["archive"], "manifest": "v1/" + "a" * 64}}
        send("POST", "/ci/receipts", submission(missing), actor=2, expect=503)
        assert send("GET", detail + "/dispatch")["state"] != "passed"
        start = perf_counter()
        expected = send("POST", "/ci/receipts", exact, actor=2)
        ms = (perf_counter() - start) * 1000
        assert expected == {"run_id": run, "outcome": outcome}
        assert send("POST", "/ci/receipts", exact, actor=2) == expected
        send("POST", "/ci/receipts", submission({**predicate, "summary": "conflict"}), actor=2, expect=409)
        run_list = send("GET", detail + "/runs?limit=1")
        assert len(run_list["runs"]) == 1
        assert "envelope" not in run_list["runs"][0]
        log_path = detail + "/runs/" + run + "/logs"
        for path in (detail + "/runs", detail + "/runs/" + run, log_path):
            send("GET", path, actor=3, expect=404)
        logs = send("GET", log_path + "?limit=1")
        assert logs["chunks"][0]["position"] == 0
        assert logs["chunks"][0]["stream"] == "stdout"
        assert logs["next_cursor"] == 1
        assert logs["complete"] is complete
        assert b"ordinary test output" in b64decode(logs["chunks"][0]["data"])
        last = send("GET", log_path + f"?after={chunks}&limit=1")
        assert last["next_cursor"] is None
        assert b64decode(last["chunks"][0]["data"]) == b"error fixture tail\n"
        send("GET", log_path + "?limit=5", expect=400)
        assert send("GET", detail + "/runs/" + run)["archive_sha256"] == digest
        assert (send("GET", detail + "/dispatch")["state"] == "passed") == (outcome == "passed")
        print(f"{outcome}: {chunks + 1} chunks, {chunks * 243 * len(b'ordinary test output' + bytes([10])) + 19} bytes, admission {ms:.1f} ms")
        return run

    receipt(False, 1)
    failed_run = receipt(True, 1, failed=True)
    completion = {"token": lease["token"]}
    send("POST", "/tasks/ticket/complete", completion, expect=409)
    wait = {"listener": "fixture-listener", "generation": 1}
    assert send("POST", "/ci/ready", wait, actor=2)["assignment"] is None
    rerun = {"run_id": failed_run}
    send("POST", detail + "/reruns", rerun, actor=2, expect=(403, 404))
    approval = send("POST", detail + "/reruns", rerun)
    assert send("POST", detail + "/reruns", rerun) == approval
    passed_run = receipt(True, 64)
    last_log = detail + "/runs/" + passed_run + "/logs"
    after = 0
    paged = []
    while True:
        page = send("GET", detail + f"/runs?limit=1&after={after}")
        paged.extend(row["run_id"] for row in page["runs"])
        after = page["next_cursor"]
        if after is None:
            break
    assert len(paged) == 3 and len(set(paged)) == 3 and paged[-1] == passed_run
    send("POST", detail + "/reruns", rerun, expect=409)
    send("POST", "/tasks/ticket/complete", completion)
    send("POST", "/nodes", {"id": "review-ticket", "path": "/task/review-ticket/", "title": "Review fixture"},
         expect=201)
    request_route = "/tasks/review-ticket/ci/requests"

    review = {
        "check_id": "review", "version": "1", "kind": "pr_review", "pr": 7, "base": "f" * 40,
        "diff_sha256": "1" * 64, "prompt_sha256": "2" * 64,
        "author": npub(OPERATOR), "reviewer": npub(listener), "harness": "claude-code",
        "model": "claude-opus-5-6", "harness_version": "2.1.356",
    }
    plan = {
        "repository": "example/code", "head": "a" * 40, "tree": "b" * 40, "policy_sha256": policy,
        "execution_sha256": "d" * 64, "execution": execution, "checks": [review],
    }
    mapping = {"review": {"author": "github/100", "reviewer": "github/200"}}
    send("POST", "/ci/plans", {**plan, "review_accounts": {"review": {
        "author": "github/100", "reviewer": "GITHUB/100",
    }}}, expect=400)
    send("POST", "/ci/plans", {**plan, "review_accounts": mapping, "checks": [
        {**review, "author": review["author"][:-1] + "q"},
    ]}, expect=400)
    for actor, name in [(2, "fixture-listener"), (3, "other-reviewer")]:
        key = PrivateKey.from_int(actor).public_key_xonly.format().hex()
        send("POST", "/ci/listeners", {
            "id": name, "principal": key, "npub": npub(key),
            "issuer_principal": OPERATOR, "issuer_npub": npub(OPERATOR), "audience": "fixture-host",
            "capacity": 1, "generation": 2, "archive_retention_seconds": retention, "lease_seconds": 60,
            "bindings": [{"project": project, "policy_sha256": policy, "check": "review",
                          "platform": "fixture", "image": image}],
        })
    for mapped in (False, True):
        approved = send("POST", "/ci/plans", {**plan, **({"review_accounts": mapping} if mapped else {})})
        new_request = send("POST", request_route, {
            "revision": 1, "plan_sha256": approved["plan_sha256"], "check_ids": ["review"],
        })
        assert send("POST", "/ci/ready", {"listener": "other-reviewer", "generation": 2}, actor=3)["assignment"] is None
        ready = send("POST", "/ci/ready", {"listener": "fixture-listener", "generation": 2}, actor=2)
        if mapped:
            assert ready["assignment"]["actor"] == npub(listener)
            assert ready["request"] == new_request
        else:
            assert ready["assignment"] is None


    return project, last_log


def driver_check(origin, signer, assignment_signer):
    import ci_driver_fixture
    def send(method,path,body=None,**options):
        return signed(origin,signer,method,"/projects/ci-fixture"+path,body,**options)
    send("POST","/bootstrap",{"recipient":OPERATOR},expect=201)
    ci_driver_fixture.exercise(send,assignment_signer)


def sqlite_check(signer, assignment_signer):
    from run import native
    with TemporaryDirectory() as state, TemporaryDirectory() as archive:
        config = {"TIXOLOGY_LOCAL_CI_ARCHIVE_DIR":str(Path(archive).resolve())}
        with ExitStack() as stack:
            def restart():
                stack.close()
                return stack.enter_context(native(Path(state),environment=config))
            project, log = exercise(restart(), signer, assignment_signer, restart)
        route = f"/projects/{project}{log}"
        with native(Path(state),environment={}) as origin:
            signed(origin,signer,"GET",route,expect=503)
            signed(origin,signer,"GET",route,actor=3,expect=404)
            signed(origin,signer,"GET",route.removesuffix("/logs"))
        with native(Path(state),environment=config) as origin:
            assert signed(origin,signer,"GET",route)["complete"]
        total = 0
        for folder in (state,archive):
            for path in Path(folder).rglob("*"):
                if path.is_file():
                    raw = path.read_bytes()
                    assert b"ordinary test output" not in raw
                    if folder == archive:
                        total += len(raw)
        assert total
        for path in Path(archive).glob("ci-log-*"):
            raw = path.read_bytes()
            assert raw
            path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
        with native(Path(state),environment=config) as origin:
            signed(origin,signer,"GET",route,expect=503)
            signed(origin,signer,"GET",route,actor=3,expect=404)
            signed(origin,signer,"GET",route.removesuffix("/logs"))
        print(f"SQLite archive files: {total} bytes",flush=True)
        if os.environ.get("TIX_CI_TEST_RECEIPT"):
            with TemporaryDirectory() as fresh, native(Path(fresh),environment=config) as origin:
                driver_check(origin,signer,assignment_signer)


def main():
    signer = build_signer()
    manifest = ROOT / "qa/Cargo.toml"
    subprocess.run(["cargo", "build", "--locked", "--manifest-path", manifest, "--example",
                    "ci_assignment_sign"], check=True)
    assignment_signer = cargo_target(manifest) / "debug/examples/ci_assignment_sign"
    if sys.argv[1:] == ["--sqlite"]:
        sqlite_check(signer,assignment_signer)
        return
    if sys.argv[1:]:
        raise SystemExit("expected --sqlite or no arguments")
    directory = ROOT / "crates/worker"
    subprocess.run(["worker-build", "--release", "--locked", "--out-dir", "build/ci-receipts",
                    "--features", "storage-probe"], cwd=directory, check=True)
    config = (directory / "wrangler.toml").read_text().replace(
        '[build]\ncommand = "worker-build --release --locked"\n', "",
    ).replace('main = "build/worker/shim.mjs"', 'main = "build/ci-receipts/worker/shim.mjs"')
    config += '\n[[r2_buckets]]\nbinding = "TIXOLOGY_TICKET_ARCHIVE"\nbucket_name = "ci-receipts-fixture"\n'
    config += '\n[vars]\nTIXOLOGY_ARCHIVE_ACTIVE_KEY_VERSION = "1"\n'
    config += f'TIXOLOGY_ARCHIVE_ENCRYPTION_KEY_1 = "{bytes([31] * 32).hex()}"\n'
    config += f'TIXOLOGY_ARCHIVE_NAMING_KEY_1 = "{bytes([51] * 32).hex()}"\n'
    with NamedTemporaryFile(mode="w", suffix=".toml", dir=directory) as settings, TemporaryDirectory() as state:
        settings.write(config)
        settings.flush()
        with ExitStack() as stack:
            def restart():
                stack.close()
                return stack.enter_context(worker(Path(state), config=Path(settings.name)))
            project, log = exercise(restart(), signer, assignment_signer, restart)
        if os.environ.get("TIX_CI_TEST_RECEIPT"):
            with TemporaryDirectory() as fresh, worker(Path(fresh), config=Path(settings.name)) as origin:
                driver_check(origin,signer,assignment_signer)
        settings.seek(0)
        settings.truncate()
        settings.write(config.split("[vars]", 1)[0])
        settings.flush()
        with worker(Path(state), config=Path(settings.name)) as origin:
            route = f"/projects/{project}{log}"
            signed(origin, signer, "GET", route, expect=503)
            signed(origin, signer, "GET", route, actor=3, expect=404)
            signed(origin, signer, "GET", route.removesuffix("/logs"))


if __name__ == "__main__":
    main()
