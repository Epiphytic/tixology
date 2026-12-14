"""Qualify mixed-role dispatch and stable contributor identity on local hosts."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
from http.client import HTTPConnection
import json
import os
from pathlib import Path
from secrets import token_hex
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from threading import Barrier
from time import monotonic, sleep, time
from unittest.mock import patch
from urllib.parse import urlsplit

from oidc_session import b64, decode_dss_signature, ec, hashes, jwk, packed
from rdf_revision_index import project_db
from run import native, worker
from workflow_lifecycle_first_event import BRANCH, BUILD, PROJECT, request
from workflow_phased_coordinator import PACKAGE, enroll
from workflow_rework_profile import BUILDER, ONTOLOGY, TECHNICAL
from workflow_schedule import policy, seed
from workflow_staged_working_roles import builder_to_independent_dispatch

CLAIM = PROJECT + "/workflow/dispatch/claim"
REVIEW_QUEUE = PROJECT + "/workflow/dispatch?phase=release&stage=review"
ISSUER = "https://issuer.tixology.test"
SUBJECT = "composable-rotating-builder"
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def stable_contributor():
    digest = sha256(b"tixology/jwt-principal/v1")
    for value in (ISSUER, SUBJECT, PROJECT.rsplit("/", 1)[-1]):
        encoded = value.encode()
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
    return "jwt:" + digest.hexdigest()


def es256(key, header, claims):
    message = ".".join(b64(packed(value)) for value in (header, claims))
    r, s = decode_dss_signature(key.sign(message.encode(), ec.ECDSA(hashes.SHA256())))
    return message + "." + b64(r.to_bytes(32, "big") + min(s, P256_ORDER - s).to_bytes(32, "big"))


def rotated(origin, method, route, data=None, *, key_id, expected=200, raw=False):
    proof_key = ec.derive_private_key(key_id, ec.SECP256R1())
    issuer_key = ec.derive_private_key(1, ec.SECP256R1())
    public = jwk(proof_key)
    now = int(time())
    access = es256(issuer_key, {"alg": "ES256", "kid": "fixture", "typ": "at+jwt"}, {
        "iss": ISSUER, "aud": ["urn:tixology:conformance"], "sub": SUBJECT, "iat": now - 1,
        "exp": now + 180, "cnf": {"jkt": b64(sha256(packed(public)).digest())},
    })
    body = None if data is None else packed(data)
    target = origin + route
    proof = es256(proof_key, {"alg": "ES256", "typ": "dpop+jwt", "jwk": public}, {
        "htm": method, "htu": target.split("?")[0], "target": target, "iat": now,
        "jti": token_hex(16), "ath": b64(sha256(access.encode()).digest()),
        "body_sha256": sha256(body or b"").hexdigest(),
    })
    location = urlsplit(origin)
    with closing(HTTPConnection(location.hostname, location.port, timeout=10)) as conn:
        conn.request(method, route, body, {"Authorization": f"DPoP {access}", "DPoP": proof,
                                          "Content-Type": "application/json"})
        response = conn.getresponse()
        payload = response.read()
    assert response.status == expected, (method, route, expected, response.status, payload)
    return payload if raw else json.loads(payload)


def multi(key, task=None):
    return {"phase": "release", "stages": ["build", "review"], "task": task,
            "lease_seconds": 60, "operation_key": key}


def cli_claim(cli, origin, actor, client):
    client.mkdir()
    cmd = [cli, "--origin", origin, "--project", PROJECT.rsplit("/", 1)[-1], "claim-next",
           "--phase", "release", "--stages", "build,review"]
    env = {"PATH": os.environ["PATH"], "TIXOLOGY_SECRET_KEY": f"{actor:064x}",
           "XDG_CONFIG_HOME": str(client), "XDG_STATE_HOME": str(client)}
    return cmd, {"cwd": client, "env": env, "stdin": subprocess.DEVNULL, "text": True}


def await_builder(cli, origin, client, db_path, release_capacity):
    cmd, options = cli_claim(cli, origin, 3, client)
    conflict = subprocess.run(cmd + ["--stage", "build"], capture_output=True, timeout=10, **options)
    assert conflict.returncode == 2 and "cannot be used with" in conflict.stderr, conflict.stderr
    with subprocess.Popen(cmd + ["--wait", "--operation-key", "builder-only"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, **options) as waiting:
        try:
            # Observe the CLI's signed empty claim while build capacity is occupied.
            deadline = monotonic() + 8
            with closing(sqlite3.connect(db_path)) as db:
                while db.execute("SELECT 1 FROM workflow_dispatch_waiters WHERE task_id = 'builder-only'").fetchone() is None:
                    assert waiting.poll() is None and monotonic() < deadline, "claim-next did not start waiting"
                    sleep(0.05)
            release_capacity()
            stdout, stderr = waiting.communicate(timeout=12)
            assert waiting.returncode == 0, stderr
            return json.loads(stdout)
        finally:
            if waiting.poll() is None:
                waiting.kill()
                waiting.communicate(timeout=5)


def qualify(host, state, signer, cli):
    task = "mixed-role-review"
    route = PROJECT + "/tasks/" + task
    workflow = route + "/workflow"
    principal = stable_contributor()
    with host(state) as origin:
        api = request(origin, signer)
        seed(api, PACKAGE)
        policy(api, parallelism=2, review=1)
        older_branch = BRANCH + "older/"
        api("POST", PROJECT + "/phases", {"id": "older", "path": older_branch}, status=201)
        api("POST", PROJECT + "/phases/older/accept", {"tasks": []})

        def enroll_older(method, target, body=None, *, actor=1, status=200, raw=False):
            if method == "POST" and target.endswith("/tasks/provision"):
                body = {**body, "assignee": ONTOLOGY}
            return api(method, target, body, actor=4 if actor == 3 else actor, status=status, raw=raw)

        enroll(enroll_older, "older-build", older_branch)

        def build(method, target, body=None, *, actor=1, status=200, raw=False):
            if method == "POST" and target.endswith("/tasks/provision") and body.get("assignee") == BUILDER:
                body = {**body, "assignee": principal}
            if method == "POST" and target.endswith("/dispatch") and actor == 2:
                body, actor = {**body, "dispatch_grant_id": "root-task"}, 1
            if actor == 3:
                return rotated(origin, method, target, body, key_id=21, expected=status, raw=raw)
            return api(method, target, body, actor=actor, status=status, raw=raw)

        result, _ = builder_to_independent_dispatch(
            build, package=PACKAGE, intake_setup=lambda client, _: enroll(client, task),
        )
        assert result == BUILD + "ontology-ready", result
        for label, reviewer in (("former-builder", principal), ("first", ONTOLOGY), ("second", TECHNICAL)):
            grant = f"{label}-ontology"
            api("POST", PROJECT + "/grants", {
                "id": grant, "parent_id": "root-task", "recipient": reviewer,
                "branch": BRANCH + task + "/", "actions": ["read", "approve"], "delegable": False,
            }, status=201)
            api("POST", PROJECT + "/workflow/review-authority", {"grant": grant, "stage": "ontology"},
                status=201)
        for key_id in (21, 22):
            denied = rotated(origin, "POST", CLAIM, multi(f"prior-builder-{key_id}", task), key_id=key_id)
            assert denied == {"task_id": None, "lease": None}, denied
        review, = api("GET", REVIEW_QUEUE + "&task=" + task, actor=4)["tasks"]
        step = review["step"]
        rotated(origin, "POST", workflow + "/review-leases", {
            **{name: step[name] for name in
               ("expected_sequence", "expected_generation", "artifact_event_id", "enrollment_event_id")},
            "attempt": 1, "role": review["claim_role"], "review_grant_id": "former-builder-ontology",
            "expected_state": review["expected_state"], "expected_revision": review["work_revision"],
            "workflow_digest": review["workflow_digest"], "lease_seconds": 60, "idempotency_key": "direct-review",
        }, key_id=22, expected=403)

        # The visible review exists and is eligible for peers, but cannot
        # suppress a worker whose actual grant authorizes building only.
        assert api("GET", REVIEW_QUEUE, actor=4)["tasks"]
        blocker = PROJECT + "/tasks/temporary-capacity"
        api("POST", PROJECT + "/nodes", {"id": "temporary-capacity", "path": BRANCH + "temporary-capacity/",
                                         "title": "Temporary build capacity"}, status=201)
        api("POST", blocker + "/accept", {})
        occupied = api("POST", blocker + "/claim", {"lease_seconds": 30})
        enroll(api, "builder-only")

        def release_capacity():
            api("POST", blocker + "/complete", {"token": occupied["token"]})
            enroll(api, "builder-arrival")

        one = await_builder(cli, origin, state.parent / f"{state.name}-wait", project_db(state), release_capacity)
        assert (one["stage"], one["task_id"]) == ("build", "builder-only"), one

        schedule = PROJECT + "/phases/release/schedule"
        policy(api, parallelism=2, build=2, review=1)
        visible = api("GET", PROJECT + "/workflow/dispatch?phase=release&stage=build", actor=4)["tasks"]
        assert [row["task_id"] for row in visible] == ["older-build"], (
            visible, api("GET", PROJECT + "/tasks/older-build/workflow", actor=4)["steps"],
        )
        api("POST", schedule, {"parallelism": 1, "build_limit": 1, "review_limit": 1,
                               "integration_limit": 1, "aging_seconds": 1, "expiry_retry_limit": 3})
        idle = {"task_id": None, "lease": None}
        legacy_review = {key: value for key, value in multi("wait-review", task).items() if key != "stages"}
        assert api("POST", CLAIM, {**legacy_review, "stage": "review"}, actor=4) == idle
        with closing(sqlite3.connect(project_db(state))) as db:
            assert db.execute("SELECT stage, task_id FROM workflow_dispatch_waiters").fetchall() == [("review", task)]
        assert api("POST", CLAIM, multi("wait-mixed"), actor=4) == idle
        with closing(sqlite3.connect(project_db(state))) as db:
            waiting = db.execute("SELECT stage, task_id FROM workflow_dispatch_waiters").fetchall()
            assert waiting == [("build", "older-build")], waiting
        policy(api, parallelism=2, review=1)
        barrier = Barrier(2)

        def contend(actor):
            barrier.wait(timeout=5)
            return actor, api("POST", CLAIM, multi(f"racing-{actor}", task), actor=actor)

        started = monotonic()
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(contend, (4, 5)))
        race_ms = round((monotonic() - started) * 1000)
        (winner, lease), = [(actor, outcome) for actor, outcome in results if outcome.get("lease")]
        loser, = [actor for actor, outcome in results if outcome["lease"] is None]
        assert (lease["stage"], lease["role"], lease["lease"]["generation"]) == (
            "review", BUILD + "ontology-reviewer", 1), lease
        assert lease["task_id"] == task
        assert api("POST", CLAIM, multi(f"racing-{winner}", task), actor=winner) == lease
        api("POST", CLAIM, {**multi(f"racing-{winner}", task), "stages": ["review"]}, actor=winner, status=409)
        assert api("GET", REVIEW_QUEUE + "&task=" + task, actor=loser)["live"] == []
        assert api("GET", schedule)["occupancy"] == {
            "active": 2, "build": 1, "review": 1, "integration": 0,
        }
        with closing(sqlite3.connect(project_db(state))) as db:
            assert db.execute("""
                SELECT count(*) FROM workflow_working_role_leases WHERE task_id = ?
                  AND role = ?
            """, (task, BUILD + "ontology-reviewer")).fetchone() == (1,)
            assert db.execute("SELECT count(*) FROM workflow_dispatch_waiters").fetchone() == (0,)

        cmd, options = cli_claim(cli, origin, winner, state.parent / f"{state.name}-resume")
        resume = subprocess.run(
            cmd + ["--task", task, "--operation-key", "cli-multi"], capture_output=True, timeout=15, **options,
        )
        assert resume.returncode == 0, resume.stderr
        reply = json.loads(resume.stdout)
        assert reply["resumed"] and reply["lease"]["event_id"] == lease["lease"]["event_id"], reply
        for selection in ({}, {"stage": "build", "stages": ["review"]}, {"stages": []},
                          {"stages": ["build", "build"]}, {"stages": ["deployment"]}):
            body = {key: value for key, value in multi("invalid").items() if key != "stages"}
            api("POST", CLAIM, {**body, **selection}, actor=winner, status=400)
    return race_ms


def profile(label, host, state, signer, cli):
    started = monotonic()
    race_ms = qualify(host, state, signer, cli)
    print(f"{label}: one eligible review lease, rotated contributor excluded, "
          f"builder wake, aged builder waiter, race {race_ms} ms, total {monotonic() - started:.2f}s",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", required=True, type=Path)
    parser.add_argument("--worker-config", required=True, type=Path)
    parser.add_argument("--signer", required=True, type=Path)
    parser.add_argument("--cli", required=True, type=Path)
    args = parser.parse_args()
    executable = args.native_bin.resolve(strict=True)
    config = args.worker_config.resolve(strict=True)
    signer = args.signer.resolve(strict=True)
    cli = args.cli.resolve(strict=True)
    with TemporaryDirectory(prefix="tix-role-matching-") as directory, patch.dict(os.environ, {
            "PATH": os.environ["PATH"], "XDG_CONFIG_HOME": directory, "XDG_STATE_HOME": directory,
            "CLOUDFLARE_CF_FETCH_ENABLED": "false", "CLOUDFLARE_DEV_REGISTRY_PATH": directory + "/registry",
            "npm_config_cache": os.environ.get("npm_config_cache", str(Path.home() / ".npm")),
            "npm_config_offline": "true",
    }, clear=True):
        for label, host in (
            ("sqlite", lambda state: native(state, executable=executable)),
            ("workerd", lambda state: worker(state, config=config)),
        ):
            profile(label, host, Path(directory) / label, signer, cli)


if __name__ == "__main__":
    main()
