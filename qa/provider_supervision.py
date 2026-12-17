"""Verify supervised checkout and relay readiness on SQLite and local workerd."""

import argparse
import json
import os
import signal
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from statistics import median
from time import monotonic, perf_counter, sleep

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "crates/native/scripts"))

from run import native, suite_worker
from manifest_registry import public
from signing import OPERATOR, build_signer
from slot2_exact_claim import signed


def exercise(origin, signer, cli, directory, deployment_root=False, broker_test=None):
    project = "supervised-provider"
    manager = public(signer, 2)
    recipient = public(signer, 3)
    other_worker = public(signer, 4)

    def send(method, route, body=None, *, expect=200, actor=1):
        return signed(origin, signer, method, f"/projects/{project}{route}", body,
                      expect=expect, actor=actor)

    def argv(*args):
        return [cli, "--origin", origin, "--project", project, *args]

    def env(actor):
        return {"HOME": str(directory), "PATH": os.environ["PATH"],
                "XDG_STATE_HOME": str(directory / "state"),
                "XDG_CONFIG_HOME": str(directory / "config"),
                "TIXOLOGY_SECRET_KEY": f"{actor:064x}"}

    def invoke(*args, actor=1, code=0):
        result = subprocess.run(argv(*args), cwd=directory, env=env(actor), capture_output=True,
                                text=True, timeout=15)
        assert result.returncode == code, (result.returncode, result.stdout, result.stderr)
        return json.loads(result.stdout) if result.stdout else None

    def manage(action, body, *, actor=1):
        if deployment_root:
            return signed(origin, signer, "POST", f"/v1/deployment/secrets/{action}",
                          body, expect=200, actor=actor)
        return send("POST", f"/secrets/{action}", body, actor=actor)

    def readiness(ticket):
        return send("POST", f"/tasks/{ticket}/secret-readiness", {"worker": recipient})

    def gate(ticket, code=0, worker=recipient):
        return invoke("secrets", "task-readiness", ticket, "--worker", worker, code=code)

    def claim_gate(ticket, lease, code=0, actor=3):
        return invoke("secrets", "claim-readiness", ticket, "--generation", lease["generation"],
                      "--revision", str(lease["revision"]), actor=actor, code=code)

    parent = "root-task"
    if deployment_root:
        epoch = invoke("authority", "epoch", "provider-test", OPERATOR, actor=11)
        parent = epoch["roots"]["task"]
    send("POST", "/bootstrap", None if deployment_root else {"recipient": OPERATOR}, expect=201)
    send("PUT", "/secrets/authoring-policy",
         {"expected_revision": 0, "enabled": True, "references": {
             "fixture": "Build fixture", "publish": "Publish fixture",
          }, "defaults": {"/task/build/": ["fixture"], "/task/publish/": ["publish"]}})
    for ticket, path in [("build", "/task/build/"), ("plain", "/task/plain/"), ("publish", "/task/publish/")]:
        send("POST", "/nodes", {"id": ticket, "path": path, "title": ticket}, expect=201)
    for grant, worker in [("worker-claim", recipient), ("other-worker-claim", other_worker)]:
        send("POST", "/grants", {"id": grant, "parent_id": parent,
             "recipient": worker, "branch": "/task/", "actions": ["read", "claim"]}, expect=201)

    assert readiness("plain")["references"] == []
    assert send("POST", "/tasks/plain/secret-readiness", {"worker": recipient}, actor=3)["references"] == []
    send("POST", "/tasks/plain/secret-readiness", {"worker": recipient, "expected_revision": 99}, expect=409)
    assert gate("plain")["status"] == "not_required"
    assert gate("build", 1)["references"] == [{"reference": "fixture", "status": "checkout_unavailable"}]
    send("POST", "/tasks/build/secret-readiness", {"worker": recipient}, actor=3, expect=403)
    scope = {"scope_kind": "root" if deployment_root else "project",
             "scope_path": "", "reference": "fixture"}
    manage("designate", scope | {"manager": manager, "max_ttl": 30,
           "purpose": "Build fixture", "recipients": [recipient, other_worker]})
    manage("designate", scope | {"reference": "publish", "manager": manager, "max_ttl": 30,
           "purpose": "Publish fixture", "recipients": [recipient]})
    build_lease = send("POST", "/tasks/build/claim", {"lease_seconds": 120}, actor=3)
    plain_lease = send("POST", "/tasks/plain/claim", {"lease_seconds": 120}, actor=3)
    publish_lease = send("POST", "/tasks/publish/claim", {"lease_seconds": 120}, actor=4)
    assert claim_gate("build", build_lease, 1) == {"status": "unavailable"}
    assert claim_gate("plain", plain_lease) == {"status": "not_required"}
    assert claim_gate("build", build_lease, 1, actor=4) is None
    assert claim_gate("build", build_lease | {"revision": build_lease["revision"] + 1}, 1) is None
    assert claim_gate("build", build_lease | {"generation": "a" * 64}, 1) is None


    recipe = directory / "recipes.ttl"
    recipe.write_text('@prefix r: <urn:tixology:secret-recipe:> .\n'
                      '<urn:fixture:recipe> r:reference "fixture" ; r:version "v1" ; '
                      f'r:recipient "{recipient}" ; r:file "/file-is-never-read-by-readiness" .\n')
    recipe.chmod(0o600)
    configuration = directory / "checkouts.json"
    configuration.write_text(json.dumps([scope | {"ttl": 12 if deployment_root else 24, "deployment_wide": deployment_root}]))
    configuration.chmod(0o600)
    empty = directory / "empty.json"
    empty.write_text("[]")
    empty.chmod(0o600)
    invoke("secrets", "supervise", "--checkouts", configuration, actor=2, code=2)
    assert readiness("build")["references"] == [{"reference": "fixture", "status": "checkout_unavailable"}]
    assert invoke("secrets", "supervise", "--checkouts", empty, actor=2)["status"] == "not_required"

    def start_provider():
        return subprocess.Popen(argv("secrets", "supervise", "--checkouts", configuration,
                                     "--recipes", recipe), cwd=directory, env=env(2),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def wait_ready(process):
        deadline = monotonic() + 15
        while process.poll() is None and monotonic() < deadline:
            attempt = subprocess.run(argv("secrets", "task-readiness", "build", "--worker", recipient),
                                     cwd=directory, env=env(1), timeout=8, capture_output=True, text=True)
            if attempt.returncode == 0:
                assert json.loads(attempt.stdout)["status"] == "ready"
                return readiness("build")["references"][0]
            sleep(0.2)
        raise AssertionError("supervised provider did not become ready")

    def stop(process, forcibly=False):
        if process.poll() is None:
            (process.kill if forcibly else process.terminate)()
        out, err = process.communicate(timeout=12)
        assert "file-is-never-read-by-readiness" not in out + err
        if not forcibly:
            assert process.returncode == 0, (process.returncode, out, err)

    with ExitStack() as cleanup:
        first = start_provider()
        cleanup.callback(stop, first, True)
        initial = wait_ready(first)
        assert initial["manager"] == manager
        durations = []
        for _ in range(20):
            start = perf_counter()
            assert claim_gate("build", build_lease) == {"status": "ready"}
            durations.append((perf_counter() - start) * 1000)
        print(f"20 worker readiness checks with 1 live provider: median {median(durations):.1f} ms, max {max(durations):.1f} ms")
        assert claim_gate("publish", publish_lease, 1, actor=4) == {"status": "unavailable"}
        send("POST", "/nodes", {"id": "short", "path": "/task/build/short/", "title": "Short lease"},
             expect=201)
        short_lease = send("POST", "/tasks/short/claim", {"lease_seconds": 2}, actor=3)
        assert claim_gate("short", short_lease, 1) in ({"status": "unavailable"}, None)

        if broker_test is not None:
            def broker_command(*args):
                broker_env = {key: value for key, value in env(3).items() if key != "TIXOLOGY_SECRET_KEY"}
                broker_env.update(TIXOLOGY_ORIGIN=origin, TIXOLOGY_PROJECT=project,
                                  TIXOLOGY_PROFILE="fixture", TIX_TEST_SESSION_KEY="3",
                                  TIX_TEST_SESSION_COMMAND=json.dumps(list(map(str, argv(*args)))))
                return subprocess.run(
                    [broker_test, "--exact", "session::tests::isolated_exact_claim_session", "--nocapture"],
                    cwd=directory, env=broker_env, capture_output=True, text=True, timeout=15,
                )

            ready = broker_command("secrets", "claim-readiness", "build", "--generation",
                                   build_lease["generation"], "--revision", str(build_lease["revision"]))
            assert ready.returncode == 0 and '{"status":"ready"}' in ready.stdout
            consumer = directory / "consumer"
            blocked = broker_command("secrets", "exec", "fixture", "--", "/usr/bin/touch", consumer)
            assert blocked.returncode != 0 and "this command cannot run inside a signing session" in blocked.stderr, (
                blocked.returncode, blocked.stdout, blocked.stderr,
            )
            assert not consumer.exists()

        if not deployment_root:
            os.kill(first.pid, signal.SIGSTOP)
            try:
                sleep(11)
                assert gate("build", 1)["references"] == [{"reference": "fixture", "status": "provider_not_ready"}]
                assert claim_gate("build", build_lease, 1) == {"status": "unavailable"}
            finally:
                os.kill(first.pid, signal.SIGCONT)
            assert wait_ready(first)["checkout_generation"] == initial["checkout_generation"]
        assert gate("build", 1, other_worker)["references"] == [{"reference":"fixture", "status":"provider_not_ready"}]
        reuse = invoke("secrets", "supervise", "--checkouts", configuration, "--recipes", recipe, actor=2)
        assert reuse["status"] == "reused"
        original_recipe = recipe.read_text()
        recipe.write_text(original_recipe.replace('"v1"', '"v2"'))
        try:
            invoke("secrets", "supervise", "--checkouts", configuration, "--recipes", recipe, actor=2, code=1)
        finally:
            recipe.write_text(original_recipe)
        invoke("secrets", "serve", "--recipes", recipe, actor=2, code=1)
        shadow = {"scope_kind": "task", "scope_path": "build", "reference": "fixture"}
        send("POST", "/secrets/block", shadow)
        assert gate("build", 1)["references"] == [{"reference": "fixture", "status": "checkout_unavailable"}]
        send("POST", "/secrets/unblock", shadow)
        assert gate("build")["status"] == "ready"
        deadline = monotonic() + 12
        while monotonic() < deadline:
            renewed = readiness("build")["references"][0]
            if renewed["checkout_expires_at"] > initial["checkout_expires_at"]:
                break
            sleep(0.3)
        else:
            raise AssertionError("manager did not renew")
        assert renewed["checkout_generation"] == initial["checkout_generation"]
        stop(first, True)
        assert gate("build", 1)["references"] == [{"reference": "fixture", "status": "provider_not_ready"}]
        assert claim_gate("build", build_lease, 1) == {"status": "unavailable"}

        second = start_provider()
        cleanup.callback(stop, second, True)
        recovered = wait_ready(second)
        assert recovered["checkout_generation"] == renewed["checkout_generation"]
        assert claim_gate("build", build_lease) == {"status": "ready"}
        stop(second, True)

        manage("release", scope | {"checkout_generation": recovered["checkout_generation"]}, actor=2)
        outside = manage("checkout", scope | {"ttl": 30}, actor=2)
        invoke("secrets", "supervise", "--checkouts", configuration, "--recipes", recipe, actor=2, code=1)
        assert readiness("build")["references"][0]["checkout_generation"] == outside["checkout_generation"]
        manage("release", scope | {"checkout_generation": outside["checkout_generation"]}, actor=2)

        third = start_provider()
        cleanup.callback(stop, third, True)
        replacement = wait_ready(third)
        assert replacement["checkout_generation"] != recovered["checkout_generation"]
        stop(third)
        assert gate("build", 1)["references"] == [{"reference": "fixture", "status": "checkout_unavailable"}]
    takeover = send("POST", "/tasks/build/force", {"lease_seconds": 60})
    assert takeover["generation"] != build_lease["generation"]
    assert claim_gate("build", build_lease, 1) is None
    print(f"{origin}: {scope['scope_kind']} scope, missing provider, reuse, renewal, restart and release passed")
    if not deployment_root:
        names = [f"ref-{index:02}" for index in range(64)]
        send("PUT", "/secrets/authoring-policy", {
            "expected_revision": 1, "enabled": True,
            "references": {name: "Profile fixture" for name in names},
            "defaults": {"/task/profile/": names},
        })
        send("POST", "/nodes", {"id": "profile", "path": "/task/profile/", "title": "Profile"},
             expect=201)
        profile_lease = send("POST", "/tasks/profile/claim", {"lease_seconds": 120}, actor=3)
        durations = []
        for _ in range(20):
            start = perf_counter()
            assert claim_gate("profile", profile_lease, 1) == {"status": "unavailable"}
            durations.append((perf_counter() - start) * 1000)
        print(f"20 worker readiness checks with 64 unavailable references: median {median(durations):.1f} ms, max {max(durations):.1f} ms")
        for ticket, count in [("build", 1), ("profile", 64)]:
            durations = []
            for _ in range(20):
                start = perf_counter()
                assert len(readiness(ticket)["references"]) == count
                durations.append((perf_counter() - start) * 1000)
            print(f"20 signed checks with {count} references: median {median(durations):.1f} ms, max {max(durations):.1f} ms")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=["native", "workerd"], required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--deployment-root", action="store_true")
    parser.add_argument("--broker-test", type=Path,
                        help="Optional CLI unit-test binary hosting a synthetic signing broker")
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    broker = args.broker_test.resolve(strict=True) if args.broker_test else None
    with TemporaryDirectory(prefix="tix-provider-supervision-") as scratch:
        directory = Path(scratch)
        signer = build_signer()
        host = native if args.host == "native" else suite_worker()
        cold = public(signer, 11) if args.deployment_root else None
        with host(directory / "host", cold_root=cold) as origin:
            exercise(origin, signer, cli, directory, args.deployment_root, broker)


if __name__ == "__main__":
    main()
