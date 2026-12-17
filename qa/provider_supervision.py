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


def exercise(origin, signer, cli, directory, deployment_root=False):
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

    parent = "root-task"
    if deployment_root:
        epoch = invoke("authority", "epoch", "provider-test", OPERATOR, actor=11)
        parent = epoch["roots"]["task"]
    send("POST", "/bootstrap", None if deployment_root else {"recipient": OPERATOR}, expect=201)
    send("PUT", "/secrets/authoring-policy",
         {"expected_revision": 0, "enabled": True, "references": {"fixture": "Build fixture"},
          "defaults": {"/task/build/": ["fixture"]}})
    for ticket, path in [("build", "/task/build/"), ("plain", "/task/plain/")]:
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

    def start():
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
        first = start()
        cleanup.callback(stop, first, True)
        initial = wait_ready(first)
        assert initial["manager"] == manager
        if not deployment_root:
            os.kill(first.pid, signal.SIGSTOP)
            try:
                sleep(11)
                assert gate("build", 1)["references"] == [{"reference": "fixture", "status": "provider_not_ready"}]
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

        second = start()
        cleanup.callback(stop, second, True)
        recovered = wait_ready(second)
        assert recovered["checkout_generation"] == renewed["checkout_generation"]
        stop(second, True)

        manage("release", scope | {"checkout_generation": recovered["checkout_generation"]}, actor=2)
        outside = manage("checkout", scope | {"ttl": 30}, actor=2)
        invoke("secrets", "supervise", "--checkouts", configuration, "--recipes", recipe, actor=2, code=1)
        assert readiness("build")["references"][0]["checkout_generation"] == outside["checkout_generation"]
        manage("release", scope | {"checkout_generation": outside["checkout_generation"]}, actor=2)

        third = start()
        cleanup.callback(stop, third, True)
        replacement = wait_ready(third)
        assert replacement["checkout_generation"] != recovered["checkout_generation"]
        stop(third)
        assert gate("build", 1)["references"] == [{"reference": "fixture", "status": "checkout_unavailable"}]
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
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    with TemporaryDirectory(prefix="tix-provider-supervision-") as scratch:
        directory = Path(scratch)
        signer = build_signer()
        host = native if args.host == "native" else suite_worker()
        cold = public(signer, 11) if args.deployment_root else None
        with host(directory / "host", cold_root=cold) as origin:
            exercise(origin, signer, cli, directory, args.deployment_root)


if __name__ == "__main__":
    main()
