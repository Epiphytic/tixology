"""Qualify signed managed builder readiness and its agreement with fresh claims."""

import argparse
from contextlib import closing
import http.client
import json
import math
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, perf_counter_ns, sleep, time, time_ns
from urllib.parse import urlencode, urlsplit

from run import native, worker
from signing import OPERATOR
from workflow_build_dispatch_preview import artifact, claim_body, commit_body, start_body
from workflow_hold_preview import lease_request
from workflow_integration_preview import TARGET
from workflow_phase_child_preview import node, phase, set_prerequisite
from workflow_rework_profile import (
    BRANCH, BUILD, BUILDER, ISSUER, ONTOLOGY, PROJECT, bootstrap, enroll_initial_attempt, signed,
)
from workflow_role_preview import (
    CHANGED_HEAD_PREVIEW_DIGEST, CURRENT_PREVIEW_SCHEMA, PHASE_CHILD_PREVIEW_DIGEST, check_schema_version,
)

DIGEST = PHASE_CHILD_PREVIEW_DIGEST
READY = PROJECT + "/workflow/builder-ready"


def ready(send, *, actor=3, limit=1, cursor=None):
    query = {"limit": limit}
    if cursor is not None:
        query["cursor"] = cursor
    listing = send("GET", READY + "?" + urlencode(query), actor=actor)
    assert set(listing) == {"tasks", "next_cursor"}, listing
    assert len(listing["tasks"]) <= limit, listing
    assert listing["next_cursor"] is None or isinstance(listing["next_cursor"], str), listing
    return listing


def unsigned_status(origin):
    destination = urlsplit(origin)
    with closing(http.client.HTTPConnection(destination.hostname, destination.port, timeout=10)) as conn:
        conn.request("GET", READY)
        response = conn.getresponse()
        response.read()
        return response.status


def ready_row(task, revision, grant, generation, *, attempt=1, priority=10):
    return {
        "task_id": task, "path": f"{BRANCH}{task}/", "priority": priority,
        "workflow_digest": DIGEST, "expected_revision": revision,
        "expected_state": BUILD + "artifact-ready", "role": BUILD + "builder",
        "attempt": attempt, "enrollment_grant_id": grant, "expected_generation": generation,
    }


def from_ready(row, key, *, seconds=300):
    """Build the exact fresh-claim request from the returned scope and generation."""
    return {
        **{field: value for field, value in row.items() if field not in {"task_id", "path", "priority"}},
        "idempotency_key": key,
        "lease_seconds": seconds,
    }


def wait_for_expired_ready(send, expires_at):
    sleep(max(0, expires_at / 1_000_000 - time() + 0.02))
    deadline = monotonic() + 5
    while True:
        listing = ready(send)
        if listing["tasks"]:
            return listing
        assert monotonic() < deadline, ("expired builder lease did not become ready", listing)
        sleep(0.05)


def exercise(host, options, signer):
    task = "builder-ready"
    with TemporaryDirectory(prefix="workflow-builder-ready-") as state:
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=DIGEST, phase=False)
            prefix = node(send, task)
            send("POST", prefix + "/accept", {
                "workflow_digest": DIGEST, "enrollment_issuer": ISSUER, "integration_target": TARGET,
            })
            path, revision, grant, _ = enroll_initial_attempt(send, task, digest=DIGEST)
            attempt = path + "/attempts/1"

            first = ready_row(task, revision, grant, 0)
            assert ready(send) == {"tasks": [first], "next_cursor": None}
            # Actor 4 has read permission through its review grant, but cannot claim this role.
            assert send("GET", path, actor=4)["work_revision"] == revision
            assert ready(send, actor=4) == {"tasks": [], "next_cursor": None}
            assert unsigned_status(origin) in (401, 403)
            for invalid in ("limit=1&limit=1", "limit=0", "limit=65", "limit=01", "cursor=",
                            "unknown=1", "cursor=" + "a" * 512):
                send("GET", READY + "?" + invalid, actor=3, expect=400)

            first_claim = from_ready(first, "short-builder-lease", seconds=3)
            send("POST", path + "/leases", first_claim, actor=4, expect=403)
            lease = send("POST", path + "/leases", first_claim, actor=3)
            assert lease["generation"] == 1
            assert ready(send) == {"tasks": [], "next_cursor": None}
            send("POST", path + "/leases", {**first_claim, "idempotency_key": "competing-lease"},
                 actor=3, expect=409)
            assert send("POST", path + "/leases", first_claim, actor=3) == lease

            second = ready_row(task, revision, grant, 1)
            assert wait_for_expired_ready(send, lease["expires_at"]) == {"tasks": [second], "next_cursor": None}
            send("POST", path + "/leases", {**first_claim, "idempotency_key": "stale-generation"},
                 actor=3, expect=409)
            next_claim = from_ready(second, "next-builder-lease")
            fresh_lease = send("POST", path + "/leases", next_claim, actor=3)
            assert fresh_lease["generation"] == 2
            assert ready(send) == {"tasks": [], "next_cursor": None}

            start = start_body(DIGEST, revision, grant, fresh_lease, "builder-start")
            send("POST", attempt + "/start", start, actor=3)
            commit = commit_body(DIGEST, revision, grant, fresh_lease, artifact(1), "builder-commit")
            committed = send("POST", attempt + "/events", commit, actor=3)
            assert committed["to_state"] == BUILD + "artifact-committed"
            assert ready(send) == {"tasks": [], "next_cursor": None}

        with host(state, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            assert send("POST", path + "/leases", next_claim, actor=3) == fresh_lease
            assert send("POST", attempt + "/events", commit, actor=3) == committed
            assert ready(send) == {"tasks": [], "next_cursor": None}
            send("POST", path + "/leases",
                 claim_body(DIGEST, revision, grant, 1, 2, "no-fresh-after-commit"), actor=3, expect=409)
        check_schema_version(state, CURRENT_PREVIEW_SCHEMA)
    print("Builder ready matched scoped claim, expiry, commit-before-dispatch and replay after restart")


def archived_preview_claim(host, options, signer):
    digest = CHANGED_HEAD_PREVIEW_DIGEST
    task = "archived-builder"
    with TemporaryDirectory(prefix="workflow-builder-ready-archive-") as state, host(state, **options) as origin:
        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        bootstrap(send, digest=digest, phase=False)
        prefix = node(send, task)
        send("POST", prefix + "/accept", {
            "workflow_digest": digest, "enrollment_issuer": ISSUER, "integration_target": TARGET,
        })
        path, revision, grant, _ = enroll_initial_attempt(send, task, digest=digest)
        assert ready(send) == {"tasks": [], "next_cursor": None}
        lease = send("POST", path + "/leases", claim_body(digest, revision, grant, 1, 0, "archived-claim"), actor=3)
        assert lease["generation"] == 1
    print("Archived preview.10 still accepts explicit builder claims and remains outside managed readiness")


def phase_blockers(host, options, signer):
    task = "phase-owned-builder"
    with TemporaryDirectory(prefix="workflow-builder-ready-phase-") as state, host(state, **options) as origin:
        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        bootstrap(send, digest=DIGEST, phase=False)
        owner = phase(send, "release", BRANCH)
        producer = phase(send, "provider", "/task/provider/")
        progress = set_prerequisite(send, owner, producer)
        progress(approved=True)

        prefix = node(send, task)
        accepted = send("POST", prefix + "/accept", {
            "workflow_digest": DIGEST, "enrollment_issuer": ISSUER, "integration_target": TARGET,
            "owning_phase_id": "release",
        })
        assert accepted["workflow"]["owning_phase"]["id"] == "release"
        path, revision, grant, _ = enroll_initial_attempt(send, task, digest=DIGEST)
        row = ready_row(task, revision, grant, 0)
        assert ready(send) == {"tasks": [row], "next_cursor": None}

        progress(approved=False)
        assert ready(send) == {"tasks": [], "next_cursor": None}
        send("POST", path + "/leases", from_ready(row, "blocked-owned-builder"), actor=3, expect=409)
        progress(approved=True)
        assert ready(send) == {"tasks": [row], "next_cursor": None}

        send("POST", PROJECT + f"/grants/{grant}/revoke")
        assert ready(send) == {"tasks": [], "next_cursor": None}
        send("POST", path + "/leases", from_ready(row, "revoked-owned-builder"), actor=3, expect=403)
    print("Phase-owned builder readiness matched blocked, restored and revoked claim scope")


def cursor_scope(host, options, signer):
    with TemporaryDirectory(prefix="workflow-builder-ready-cursor-") as state, host(state, **options) as origin:
        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        bootstrap(send, digest=DIGEST, phase=False)
        rows = []
        for task in ("cursor-builder-a", "cursor-builder-b"):
            prefix = node(send, task)
            send("POST", prefix + "/accept", {
                "workflow_digest": DIGEST, "enrollment_issuer": ISSUER, "integration_target": TARGET,
            })
            _, revision, grant, _ = enroll_initial_attempt(send, task, digest=DIGEST)
            rows.append(ready_row(task, revision, grant, 0))
        rows.sort(key=lambda item: item["enrollment_grant_id"])
        page = ready(send)
        cursor = page["next_cursor"]
        assert page["tasks"] == rows[:1] and isinstance(cursor, str) and cursor, page
        assert ready(send, cursor=cursor) == {"tasks": rows[1:], "next_cursor": None}

        query = "?" + urlencode({"limit": 1, "cursor": cursor})
        send("GET", READY + query, actor=4, expect=400)
        other_project = PROJECT + "-other"
        send("POST", other_project + "/bootstrap", {"recipient": OPERATOR}, expect=201)
        send("GET", other_project + "/workflow/builder-ready" + query, actor=3, expect=400)
        for invalid in ("x" + cursor[1:], cursor[:-1] + ("a" if cursor[-1] != "a" else "b")):
            send("GET", READY + "?" + urlencode({"cursor": invalid}), actor=3, expect=400)
        send("POST", PROJECT + f"/keys/{BUILDER}/revoke")
        send("GET", READY + query, actor=3, expect=403)
    print("Builder-ready cursor seeks by exact grant and rejects changed version, scope and binding")


def default_denial(host, options, signer):
    with TemporaryDirectory(prefix="workflow-builder-ready-default-") as state, host(state, **options) as origin:
        signed(origin, signer, "POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expect=201)
        signed(origin, signer, "GET", READY, expect=404)
        assert unsigned_status(origin) in (401, 403, 404)
    print("Default host refused signed and unsigned managed builder-ready requests")


def pending_revision(host, options, signer):
    task = "ready-pending-revision"
    with TemporaryDirectory(prefix="workflow-builder-ready-pending-") as state:
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=DIGEST, phase=False)
            prefix = node(send, task)
            send("POST", prefix + "/accept", {
                "workflow_digest": DIGEST, "enrollment_issuer": ISSUER, "integration_target": TARGET,
            })
            path, revision, grant, _ = enroll_initial_attempt(send, task, digest=DIGEST)
            expected = ready_row(task, revision, grant, 0)
            assert ready(send) == {"tasks": [expected], "next_cursor": None}

        # Model a stored pending revision. Ordinary claims cannot create
        # this state on an already pinned builder ticket through HTTP.
        root = Path(state)
        for database in sorted(set(root.rglob("*.sqlite")) | set(root.rglob("*.sqlite3"))):
            with closing(sqlite3.connect(database.as_uri() + "?mode=rw", uri=True)) as db, db:
                if db.execute("SELECT 1 FROM sqlite_schema WHERE name = 'task_work_state'").fetchone() is None:
                    continue
                if db.execute("SELECT 1 FROM nodes WHERE id = ?", (task,)).fetchone() is None:
                    continue
                db.execute("PRAGMA foreign_keys = ON")
                recorded_at = time_ns() // 1000
                generation = "stored-proposal-acquisition"
                db.execute(
                    "INSERT INTO task_claim_acquisitions "
                    "(generation,task_id,owner,acquired_at,forced) VALUES (?,?,?,?,0)",
                    (generation, task, BUILDER, recorded_at),
                )
                db.execute(
                    "INSERT OR IGNORE INTO task_work_revisions "
                    "(task_id,revision,author,recorded_at,content) VALUES (?,?,?,?,?)",
                    (task, revision, OPERATOR, recorded_at, "{}"),
                )
                db.execute(
                    "INSERT INTO task_work_revisions "
                    "(task_id,revision,author,recorded_at,content,proposal_generation,proposal_write_grant_id) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (task, revision + 1, OPERATOR, recorded_at, "{}", generation, "root-task"),
                )
                db.execute(
                    "INSERT INTO task_work_state VALUES (?,?,?) "
                    "ON CONFLICT(task_id) DO UPDATE SET pending_revision = excluded.pending_revision",
                    (task, revision, revision + 1),
                )
                break
        else:
            raise AssertionError("did not locate the persisted workflow task")

        with host(state, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            assert ready(send) == {"tasks": [], "next_cursor": None}
            send("POST", path + "/leases", from_ready(expected, "pending-revision-claim"), actor=3, expect=409)
    print("A persisted pending revision refused fresh builder readiness and exact claim")


def p95(values):
    return sorted(values)[math.ceil(.95 * len(values)) - 1]


def profile(host, options, signer, *, own=192, other=256, times=16):
    initial_ms, next_ms = [], []
    with TemporaryDirectory(prefix="workflow-builder-ready-profile-") as state, host(state, **options) as url:
        def send(*parts, **kwargs):
            return signed(url, signer, *parts, **kwargs)

        bootstrap(send, digest=DIGEST, phase=False)
        task = "bounded-ready-child"
        prefix = node(send, task)
        send("POST", prefix + "/accept", {
            "workflow_digest": DIGEST, "enrollment_issuer": ISSUER, "integration_target": TARGET,
        })
        path, revision, grant, _ = enroll_initial_attempt(send, task, digest=DIGEST)
        row = ready_row(task, revision, grant, 0)
        assert ready(send, limit=64) == {"tasks": [row], "next_cursor": None}

        # The known live grant sorts after all fixture-only grant IDs.
        key_prefix = "0" * 16
        assert key_prefix + "0" * 4 < grant, grant
        for index in range(own + other):
            send("POST", PROJECT + "/grants", {
                "id": key_prefix + f"{index:04x}", "parent_id": "root-task",
                "recipient": BUILDER if index < own else ONTOLOGY,
                "branch": f"{BRANCH}unowned-fixture-{index}/", "actions": ["claim"],
                "delegable": False,
            }, expect=201)

        for _ in range(times):
            start = perf_counter_ns()
            page = ready(send, limit=64)
            initial_ms.append((perf_counter_ns() - start) / 1_000_000)
            assert page["tasks"] == [] and page["next_cursor"], page
            start = perf_counter_ns()
            tail = ready(send, limit=64, cursor=page["next_cursor"])
            next_ms.append((perf_counter_ns() - start) / 1_000_000)
            assert tail == {"tasks": [row], "next_cursor": None}, tail
        lookup = READY + "?" + urlencode({"cursor": page["next_cursor"]})
        send("GET", lookup, actor=4, expect=400)
        claimed = send("POST", path + "/leases", from_ready(row, "profile-confirm-ready"), actor=3)
        assert claimed["generation"] == 1
        assert ready(send, limit=64, cursor=page["next_cursor"]) == {"tasks": [], "next_cursor": None}
    print(json.dumps({
        "actor_unusable_leaves": own, "other_actor_unusable_leaves": other, "timed_requests_per_page": times,
        "first_page_p95_ms": p95(initial_ms), "second_page_p95_ms": p95(next_ms),
    }))


def late_profile(host, options, signer, *, count=130, samples=8):
    first_ms, tail_ms = [], []
    with TemporaryDirectory(prefix="workflow-builder-ready-late-profile-") as state, host(state, **options) as origin:
        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        bootstrap(send, digest=DIGEST, phase=False)
        owner = phase(send, "release", BRANCH)
        producer = phase(send, "provider", "/task/provider/")
        progress = set_prerequisite(send, owner, producer)
        progress(approved=True)
        prepared = []
        for index in range(count):
            task = f"late-ready-{index:03}"
            prefix = node(send, task)
            send("POST", prefix + "/accept", {
                "workflow_digest": DIGEST, "enrollment_issuer": ISSUER, "integration_target": TARGET,
                "owning_phase_id": "release",
            })
            path, revision, grant, _ = enroll_initial_attempt(send, task, digest=DIGEST)
            prepared.append((path, ready_row(task, revision, grant, 0)))
        expected = sorted((row for _, row in prepared), key=lambda row: row["enrollment_grant_id"])
        full = ready(send, limit=64)
        assert full["tasks"] == expected[:64] and full["next_cursor"], full
        second = ready(send, limit=64, cursor=full["next_cursor"])
        assert second["tasks"] == expected[64:128] and second["next_cursor"], second
        assert ready(send, limit=64, cursor=second["next_cursor"]) == {
            "tasks": expected[128:], "next_cursor": None,
        }

        progress(approved=False)
        path, formerly_ready = prepared[0]
        send("POST", path + "/leases", from_ready(formerly_ready, "late-profile-blocked"), actor=3, expect=409)
        for _ in range(samples):
            start = perf_counter_ns()
            page = ready(send, limit=64)
            first_ms.append((perf_counter_ns() - start) / 1_000_000)
            assert page["tasks"] == [] and page["next_cursor"], page
            start = perf_counter_ns()
            tail = ready(send, limit=64, cursor=page["next_cursor"])
            tail_ms.append((perf_counter_ns() - start) / 1_000_000)
            assert tail == {"tasks": [], "next_cursor": None}, tail
        progress(approved=True)
        assert ready(send, limit=64) == full
    print(json.dumps({
        "blocked_enrolled_children": count, "timed_requests_per_page": samples,
        "first_page_p95_ms": p95(first_ms), "continuation_p95_ms": p95(tail_ms),
    }))


def upgrade(host, old, new, signer):
    with TemporaryDirectory(prefix="builder-ready-v37-lease-upgrade-") as state:
        task = "v37-builder-lease"
        with host(state, crash_on_exit=True, **old) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=DIGEST, phase=False)
            prefix = node(send, task)
            send("POST", prefix + "/accept", {
                "workflow_digest": DIGEST, "enrollment_issuer": ISSUER, "integration_target": TARGET,
            })
            path, revision, grant, _ = enroll_initial_attempt(send, task, digest=DIGEST)
            request = lease_request(DIGEST, revision, grant, 0, "lease-from-v37", seconds=1)
            receipt = send("POST", path + "/leases", request, actor=3)
        check_schema_version(state, 37)
        with host(state, **new) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            assert send("POST", path + "/leases", request, actor=3) == receipt
            next_row = ready_row(task, revision, grant, 1, priority=100)
            assert wait_for_expired_ready(send, receipt["expires_at"]) == {
                "tasks": [next_row], "next_cursor": None,
            }
            followup = from_ready(next_row, "exact-v38-resumption")
            next_lease = send("POST", path + "/leases", followup, actor=3)
            assert next_lease["generation"] == 2
            assert send("POST", path + "/leases", request, actor=3) == receipt
            assert ready(send) == {"tasks": [], "next_cursor": None}
        check_schema_version(state, CURRENT_PREVIEW_SCHEMA)
    print("Schema 37 exact lease replay survived schema 38 and fresh ready matched the next signed generation")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("host", choices=("native", "worker"))
    parser.add_argument("signer", type=Path)
    parser.add_argument("host_config", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--expect-default", action="store_true")
    mode.add_argument("--profile", action="store_true")
    mode.add_argument("--late-profile", action="store_true")
    mode.add_argument("--previous-config", type=Path)
    args = parser.parse_args()
    config = args.host_config.resolve()
    choices = {"native": (native, {"executable": config}), "worker": (worker, {"config": config})}
    host, options = choices[args.host]
    signer = args.signer.resolve()
    if args.expect_default:
        default_denial(host, options, signer)
    elif args.profile:
        profile(host, options, signer)
    elif args.late_profile:
        late_profile(host, options, signer)
    elif args.previous_config:
        (option,) = options
        upgrade(host, {option: args.previous_config.resolve()}, options, signer)
    else:
        exercise(host, options, signer)
        archived_preview_claim(host, options, signer)
        phase_blockers(host, options, signer)
        cursor_scope(host, options, signer)
        pending_revision(host, options, signer)
