"""Qualify signed preview.11 builder wakes on disposable hosts. Requires cryptography for the bearer fixture."""

import argparse
from base64 import urlsafe_b64encode
from contextlib import closing
from hashlib import sha256
import http.client
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep, time
from urllib.parse import urlencode, urlsplit

from run import JWT_CONFIG, native, worker
from signing import OPERATOR, authorize
from workflow_build_dispatch_preview import actor_race, artifact, claim_body, commit_body, dispatch_body, start_body
from workflow_builder_ready_preview import DIGEST, from_ready, ready, ready_row
from workflow_integration_preview import TARGET
from workflow_phase_child_preview import node, phase, set_prerequisite
from workflow_rework_profile import (
    BRANCH, BUILD, BUILDER, ISSUER, PROJECT, WORKFLOW, bootstrap, enroll_initial_attempt,
    enrollment_request, grant_request, review_request, signed,
)
from workflow_role_preview import CURRENT_PREVIEW_SCHEMA, check_schema_version

CHANGES = PROJECT + "/workflow/builder-ready/changes"
PROFILE = "builder-direct-v1"
SCOPE_PROFILE = "builder-scope-v2"


def target(grant):
    return CHANGES + "?" + urlencode({"grant": grant})


def scope_target(grant):
    return target(grant) + "&profile=" + SCOPE_PROFILE


def wake(send, grant, version, *, active=False):
    result = send("GET", target(grant), actor=3)
    assert type(result.get("lease_active")) is bool, result
    assert result == {"profile": PROFILE, "version": str(version), "lease_active": active}, result


def fixture(send, task):
    bootstrap(send, digest=DIGEST, phase=False)
    prefix = node(send, task)
    send("POST", prefix + "/accept", {
        "workflow_digest": DIGEST, "enrollment_issuer": ISSUER, "integration_target": TARGET,
    })
    path, revision, grant, enrollment = enroll_initial_attempt(send, task, digest=DIGEST)
    return path, revision, grant, enrollment


def get_status(origin, resource, *, authorization=None):
    dest = urlsplit(origin)
    with closing(http.client.HTTPConnection(dest.hostname, dest.port, timeout=10)) as connection:
        headers = {"Authorization": authorization} if authorization else {}
        connection.request("GET", resource, headers=headers)
        response = connection.getresponse()
        response.read()
        return response.status


def bearer_scope_denied(origin, send, task, path, grant):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    config = json.loads(JWT_CONFIG)
    issuer, subject = config["issuer"], "builder-wake-reader"
    digest = sha256(b"tixology/jwt-principal/v1")
    for field in (issuer, subject, PROJECT.rsplit("/", 1)[1]):
        value = field.encode()
        digest.update(len(value).to_bytes(8, "big"))
        digest.update(value)
    send("POST", PROJECT + "/grants", {
        "id": "builder-wake-bearer-read", "parent_id": "root-task",
        "recipient": "jwt:" + digest.hexdigest(), "branch": f"{BRANCH}{task}/",
        "actions": ["read"], "delegable": False,
    }, expect=201)
    now = int(time())
    claims = {"iss": issuer, "aud": [config["audience"]], "sub": subject, "iat": now - 1, "exp": now + 60}

    def b64(data):
        return urlsafe_b64encode(data).rstrip(b"=").decode()

    # Scalar 1 is the disposable fixture JWK in qa/fixtures/jwt-config.json.
    header = {"alg": "ES256", "typ": "at+jwt", "kid": "fixture"}
    message = ".".join(b64(json.dumps(value).encode()) for value in (header, claims))
    signature = ec.derive_private_key(1, ec.SECP256R1()).sign(message.encode(), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(signature)
    bearer = f"Bearer {message}.{b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"
    assert get_status(origin, path, authorization=bearer) == 200
    assert get_status(origin, target(grant), authorization=bearer) == 403


def pause_without_requests(expires_at):
    # Both hosts schedule maintenance at whole-second deadlines. Allow a full
    # extra tick after the first whole second that can observe this expiry.
    after_maintenance = (expires_at + 999_999) // 1_000_000 + 1
    sleep(max(0, after_maintenance - time()))


def exercise(host, options, signer):
    task = "direct-builder-wake"
    with TemporaryDirectory(prefix="workflow-builder-direct-wake-") as state:
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            path, revision, grant, enrollment = fixture(send, task)
            wake(send, grant, 1)
            assert ready(send) == {"tasks": [ready_row(task, revision, grant, 0)], "next_cursor": None}

            # A signed task reader and an unsigned caller cannot see this version.
            assert send("GET", path, actor=4)["work_revision"] == revision
            foreign = send("GET", target(grant), actor=4, expect=404)
            unknown = send("GET", target("unallocated-builder-grant"), actor=4, expect=404)
            assert foreign == unknown, (foreign, unknown)
            assert get_status(origin, target(grant)) in (401, 403)
            bearer_scope_denied(origin, send, task, path, grant)
            for query in ("", "?grant=", "?grant=one&grant=two", "?unknown=one"):
                send("GET", CHANGES + query, actor=3, expect=400)

            short = claim_body(DIGEST, revision, grant, 1, 0, "short-wake-claim", seconds=6)
            lease = send("POST", path + "/leases", short, actor=3)
            assert lease["generation"] == 1, lease
            wake(send, grant, 2, active=True)
            assert send("POST", path + "/leases", short, actor=3) == lease
            wake(send, grant, 2, active=True)

            pause_without_requests(lease["expires_at"])
            wake(send, grant, 3)
            assert ready(send) == {"tasks": [ready_row(task, revision, grant, 1)], "next_cursor": None}
            assert send("POST", path + "/leases", short, actor=3) == lease
            wake(send, grant, 3)

            claim = claim_body(DIGEST, revision, grant, 1, 1, "replacement-wake-claim")
            lease = send("POST", path + "/leases", claim, actor=3)
            assert lease["generation"] == 2, lease
            wake(send, grant, 4, active=True)

            attempt = path + "/attempts/1"
            start = start_body(DIGEST, revision, grant, lease, "wake-builder-start")
            send("POST", attempt + "/start", start, actor=3)
            wake(send, grant, 4, active=True)
            patch = artifact(1)
            commit = commit_body(DIGEST, revision, grant, lease, patch, "wake-builder-commit")
            receipt = send("POST", attempt + "/events", commit, actor=3)
            assert receipt["to_state"] == BUILD + "artifact-committed", receipt
            wake(send, grant, 5)
            assert ready(send) == {"tasks": [], "next_cursor": None}

        with host(state, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            wake(send, grant, 5)
            assert send("POST", path + "/leases", claim, actor=3) == lease
            assert send("POST", attempt + "/events", commit, actor=3) == receipt
            wake(send, grant, 5)
            dispatch = dispatch_body(DIGEST, revision, receipt, patch, "wake-dispatch")
            send("POST", attempt + "/dispatch", dispatch, actor=2)
            wake(send, grant, 5)
            actor, decision = review_request(send, path, revision, 1, enrollment, patch, receipt,
                                             request_changes=True, digest=DIGEST)
            rejected = send("POST", attempt + "/reviews", decision, actor=actor)
            wake(send, grant, 5)
            provisioned = send("POST", PROJECT + "/tasks/provision",
                               grant_request(task, revision, rejected, digest=DIGEST), actor=6, expect=201)
            replacement = provisioned["grants"][0]["id"]
            request = {**enrollment_request(revision, rejected, replacement), "workflow_digest": DIGEST}
            send("POST", path + "/attempts/2/enroll", request, actor=3)
            wake(send, replacement, 1)
            absent = send("GET", target("unallocated-builder-grant"), actor=3, expect=404)
            # The old leaf still exists and belongs to actor 3, but no longer
            # names the current enrollment. Its previous version stays hidden.
            assert send("GET", target(grant), actor=3, expect=404) == absent
            send("POST", PROJECT + f"/grants/{replacement}/revoke")
            assert send("GET", target(replacement), actor=3, expect=404) == absent
        check_schema_version(state, CURRENT_PREVIEW_SCHEMA)
    print("Builder wake versions covered enrollment, fresh claim, quiet expiry and commit before dispatch")
    print("Exact claim and artifact replays did not change the counter after process death")


def deactivate(send):
    return send("POST", PROJECT + "/workflow/activations", {
        "workflow": WORKFLOW, "digest": None, "expected_generation": 1,
        "idempotency_key": "deactivate-builder-wake-selection",
    })


def grandfathered_pin(host, options, signer):
    task = "wake-after-deactivation"
    with TemporaryDirectory(prefix="workflow-builder-direct-wake-frozen-pin-") as state, host(state, **options) as origin:
        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        path, revision, grant, _ = fixture(send, task)
        assert deactivate(send)["digest"] is None
        wake(send, grant, 1)
        assert ready(send) == {"tasks": [ready_row(task, revision, grant, 0)], "next_cursor": None}
        claim = claim_body(DIGEST, revision, grant, 1, 0, "claim-frozen-wake")
        lease = send("POST", path + "/leases", claim, actor=3)
        wake(send, grant, 2, active=True)
        attempt = path + "/attempts/1"
        send("POST", attempt + "/start", start_body(DIGEST, revision, grant, lease, "start-frozen-wake"),
             actor=3)
        send("POST", attempt + "/events",
             commit_body(DIGEST, revision, grant, lease, artifact(1), "commit-frozen-wake"), actor=3)
        wake(send, grant, 3)
    print("An existing preview.11 pin kept its direct wakes after project deactivation")


def upgrade(host, previous, current, signer, *, previous_default=None):
    task = "builder-wake-from-v38"
    with TemporaryDirectory(prefix="workflow-builder-wake-v38-") as state:
        with host(state, crash_on_exit=True, **previous) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            path, revision, grant, _ = fixture(send, task)
            send("GET", target(grant), actor=3, expect=404)
            assert deactivate(send)["digest"] is None
            claim = claim_body(DIGEST, revision, grant, 1, 0, "lease-from-v38", seconds=20)
            lease = send("POST", path + "/leases", claim, actor=3)
        check_schema_version(state, 38)
        if previous_default:
            with host(state, crash_on_exit=True, **previous_default) as origin:
                signed(origin, signer, "GET", PROJECT + f"/tasks/{task}/status")
            check_schema_version(state, 39)

        with host(state, **current) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            # The first request upgrades the persisted object. No writes are
            # sent before expiry, so migration must make the alarm discoverable.
            wake(send, grant, 0, active=True)
            pause_without_requests(lease["expires_at"])
            wake(send, grant, 1)
            assert send("POST", path + "/leases", claim, actor=3) == lease
            wake(send, grant, 1)
            assert ready(send) == {"tasks": [ready_row(task, revision, grant, 1)], "next_cursor": None}
        check_schema_version(state, CURRENT_PREVIEW_SCHEMA)
    if previous_default:
        print("A cold preview read armed an existing deadline after a default host upgraded the schema")
    else:
        print("The persisted schema-38 lease armed a durable wake on the first upgraded read")


def restart_active(host, options, signer):
    task = "wake-active-restart"
    with TemporaryDirectory(prefix="workflow-builder-direct-wake-active-restart-") as state:
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            path, revision, grant, _ = fixture(send, task)
            claim = claim_body(DIGEST, revision, grant, 1, 0, "lease-before-host-death", seconds=8)
            lease = send("POST", path + "/leases", claim, actor=3)
            wake(send, grant, 2, active=True)

        with host(state, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            pause_without_requests(lease["expires_at"])
            wake(send, grant, 3)
            assert send("POST", path + "/leases", claim, actor=3) == lease
            wake(send, grant, 3)
    print("An active builder deadline expired after process death without requests to the project")


def fail_alarm_request(origin, signer, resource, payload):
    encoded = json.dumps(payload, separators=(",", ":")).encode()
    dest = urlsplit(origin)
    headers = {
        "Authorization": authorize(signer, origin, "POST", resource, encoded, f"{3:064x}"),
        "Content-Type": "application/json",
        "X-Tixology-Test-Fail-Alarm": "1",
    }
    with closing(http.client.HTTPConnection(dest.hostname, dest.port, timeout=10)) as connection:
        connection.request("POST", resource, encoded, headers)
        response = connection.getresponse()
        assert response.status == 500, (resource, response.status, response.read())


def alarm_rollback(host, options, signer):
    task = "wake-alarm-rollback"
    with TemporaryDirectory(prefix="workflow-builder-wake-rollback-") as state:
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            path, revision, grant, _ = fixture(send, task)
            wake(send, grant, 1)

        # The loopback storage probe accepts alarm fault injection only from
        # the configured test operator. Keep the builder's original scoped grant.
        with host(state, operator=BUILDER, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            wake(send, grant, 1)
            claim = claim_body(DIGEST, revision, grant, 1, 0, "rejected-alarm-claim")
            fail_alarm_request(origin, signer, path + "/leases", claim)
            wake(send, grant, 1)
            assert ready(send) == {"tasks": [ready_row(task, revision, grant, 0)], "next_cursor": None}
            lease = send("POST", path + "/leases", claim, actor=3)
            assert lease["generation"] == 1
            wake(send, grant, 2, active=True)
            attempt = path + "/attempts/1"
            send("POST", attempt + "/start", start_body(DIGEST, revision, grant, lease, "alarm-worker-start"),
                 actor=3)
            commit = commit_body(DIGEST, revision, grant, lease, artifact(1), "rejected-alarm-commit")
            fail_alarm_request(origin, signer, attempt + "/events", commit)
            wake(send, grant, 2, active=True)
            send("POST", attempt + "/events", commit, actor=3)
            wake(send, grant, 3)
    print("Injected Workerd alarm failures rolled back wake bumps, lease claims and artifact commits")


def default_denial(host, options, signer):
    with TemporaryDirectory(prefix="workflow-builder-direct-wake-default-") as state, host(state, **options) as origin:
        signed(origin, signer, "POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expect=201)
        signed(origin, signer, "GET", target("unallocated-builder-grant"), actor=3, expect=404)
        signed(origin, signer, "GET", scope_target("unallocated-builder-grant"), actor=3, expect=404)
        assert get_status(origin, target("unallocated-builder-grant")) in (401, 403, 404)
    print("Default host refused signed and unsigned builder wake requests")


def phase_wake(host, options, signer):
    task = "inherited-phase-wake"
    with TemporaryDirectory(prefix="workflow-builder-phase-wake-") as state:
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=DIGEST, phase=False)
            owner = phase(send, "release", BRANCH)
            producer = phase(send, "provider", "/task/provider/")
            progress = set_prerequisite(send, owner, producer)
            progress(approved=True)
            prefix = node(send, task)
            send("POST", prefix + "/accept", {
                "workflow_digest": DIGEST, "enrollment_issuer": ISSUER,
                "integration_target": TARGET, "owning_phase_id": "release",
            })
            path, revision, grant, _ = enroll_initial_attempt(send, task, digest=DIGEST)
            row = ready_row(task, revision, grant, 0)

            def check(version, *, claimable, active=False):
                wake(send, grant, version, active=active)
                assert send("GET", scope_target(grant), actor=3) == {
                    "profile": SCOPE_PROFILE, "version": str(version),
                    "lease_active": active, "ready": claimable,
                }

            check(1, claimable=True)
            before_read = send("GET", path)
            check(1, claimable=True)
            assert send("GET", path) == before_read
            assert ready(send) == {"tasks": [row], "next_cursor": None}
            missing = send("GET", scope_target("unallocated-builder-grant"), actor=4, expect=404)
            assert send("GET", scope_target(grant), actor=4, expect=404) == missing
            assert get_status(origin, scope_target(grant)) in (401, 403)
            send("GET", target(grant) + "&profile=unknown", actor=3, expect=400)
            send("GET", scope_target(grant) + "&profile=" + SCOPE_PROFILE, actor=3, expect=400)
            progress(approved=False)
            check(1, claimable=False)
            assert ready(send) == {"tasks": [], "next_cursor": None}
            claim = from_ready(row, "claim-after-phase-restore", seconds=60)
            send("POST", path + "/leases", claim, actor=3, expect=409)

        with host(state, **options) as origin:
            check(1, claimable=False)
            restored_revision = progress(approved=True, override=False)
            check(1, claimable=False)
            send("POST", owner + "/prerequisites/provider/override", {
                "revision": "1" * 40, "reason": "Stale producer review",
            }, expect=409)
            send("POST", owner + "/prerequisites/provider/override", {
                "revision": restored_revision, "reason": "Restore current reviewed producer phase",
            })
            check(1, claimable=True)
            assert ready(send) == {"tasks": [row], "next_cursor": None}
            send("POST", path + "/leases", {
                **claim, "expected_revision": revision + 1,
            }, actor=3, expect=409)

            def contend(key):
                return send("POST", path + "/leases", {**claim, "idempotency_key": key},
                            actor=3, expect=(200, 409))

            winner, receipt = actor_race(contend)
            claim["idempotency_key"] = winner
            check(2, claimable=False, active=True)
            assert send("POST", path + "/leases", claim, actor=3) == receipt
            check(2, claimable=False, active=True)
            send("POST", PROJECT + f"/grants/{grant}/revoke")
            assert send("GET", scope_target(grant), actor=3, expect=404) == missing
    print("Scoped builder changes matched phase-blocked, restored, claimed and revoked readiness after restart")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("host", choices=("native", "worker"))
    parser.add_argument("signer", type=Path)
    parser.add_argument("host_config", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--expect-default", action="store_true")
    mode.add_argument("--fail-alarm", action="store_true", help="requires a Workerd storage-probe build")
    mode.add_argument("--previous-config", type=Path, help="schema-38 host with the workflow preview enabled")
    mode.add_argument("--restart-active", action="store_true")
    mode.add_argument("--phase-wake", action="store_true")
    parser.add_argument(
        "--previous-default-config", type=Path,
        help="schema-39 default host used to upgrade persisted state before the preview restart",
    )
    args = parser.parse_args()
    config = args.host_config.resolve()
    host, option = {"native": (native, "executable"), "worker": (worker, "config")}[args.host]
    options = {option: config}
    signer = args.signer.resolve()
    if args.previous_default_config and not args.previous_config:
        parser.error("--previous-default-config requires --previous-config")
    if args.expect_default:
        default_denial(host, options, signer)
    elif args.fail_alarm:
        if args.host != "worker":
            parser.error("--fail-alarm requires the Worker host")
        alarm_rollback(host, options, signer)
    elif args.restart_active:
        restart_active(host, options, signer)
    elif args.phase_wake:
        phase_wake(host, options, signer)
    elif args.previous_config:
        old_default = {option: args.previous_default_config.resolve()} if args.previous_default_config else None
        upgrade(host, {option: args.previous_config.resolve()}, options, signer, previous_default=old_default)
    else:
        exercise(host, options, signer)
        grandfathered_pin(host, options, signer)
