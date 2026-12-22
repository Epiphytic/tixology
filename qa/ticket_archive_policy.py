"""Exercise bounded archive preview wakes on local project hosts."""
import argparse
from contextlib import closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time

from rdf_revision_index import project_db
from run import native, suite_worker
from signing import build_signer
from workflow_rework_profile import BUILDER, PHASE_REVIEWER, signed

PROJECT = "/projects/archive-fixture"


def exercise(host, signer):
    with TemporaryDirectory(prefix="tix-archive-policy-") as state, host(state) as origin:
        def call(method, route, body=None, **kwargs):
            return signed(origin, signer, method, PROJECT + route, body, **kwargs)

        call("POST", "/bootstrap", {"recipient": PHASE_REVIEWER}, expect=201)
        assert call("GET", "/archive/policy") == {"configured": False}
        call("GET", "/archive/policy", actor=3, expect=403)
        settings = {"scope": "/task/", "interval_seconds": 1, "batch_size": 1}
        generation = call("PUT", "/archive/policy", settings)["generation"]
        approval = {"generation": generation, "expires_at": int(time()) + 40}
        call("POST", "/archive/approve", approval, expect=403)
        call("POST", "/archive/resume", {}, expect=403)
        call("POST", "/archive/approve", approval, actor=2)
        before = call("GET", "/archive/policy")
        assert call("GET", "/archive/preview")["scanned"] == 0
        assert call("GET", "/archive/policy") == before
        call("POST", "/archive/resume", {})
        deadline = monotonic() + 8
        while monotonic() < deadline:
            report = call("GET", "/archive/policy")["last_report"]
            if report is not None:
                assert report["scanned"] == report["archived"] == 0
                break
            sleep(0.25)
        else:
            raise AssertionError("independent archive wake did not publish its report")
        renewed = {**approval, "expires_at": int(time()) + 60}
        call("POST", "/archive/approve", renewed, actor=2)
        assert call("GET", "/archive/policy")["paused"]
        call("POST", "/archive/resume", {})
        call("POST", "/archive/revoke", {}, actor=2)
        revoked = call("GET", "/archive/policy")
        assert revoked["paused"] and revoked["approved_until"] is None
        assert revoked["generation"] == generation + 1
        call("POST", "/archive/resume", {}, expect=403)


def exercise_retry(host, signer):
    with TemporaryDirectory(prefix="tix-archive-retry-") as state:
        with host(state) as origin:
            signed(origin, signer, "POST", PROJECT + "/bootstrap",
                   {"recipient": PHASE_REVIEWER}, expect=201)
            settings = {"scope": "/task/", "interval_seconds": 1, "batch_size": 1}
            generation = signed(origin, signer, "PUT", PROJECT + "/archive/policy", settings)["generation"]
            approval = {"generation": generation, "expires_at": int(time()) + 150}
            signed(origin, signer, "POST", PROJECT + "/archive/approve", approval, actor=2)
        path = project_db(state)
        with closing(sqlite3.connect(path)) as db:
            db.execute("""
                CREATE TRIGGER fail_first_archive_preview BEFORE UPDATE OF last_report ON ticket_archive_policy
                WHEN OLD.next_run = 0
                BEGIN SELECT RAISE(ABORT, 'archive retry fixture'); END
            """)
            db.commit()
        with host(state) as origin:
            started = int(time())
            signed(origin, signer, "POST", PROJECT + "/archive/resume", {})
            with closing(sqlite3.connect(path)) as db:
                deadline = monotonic() + 11
                while monotonic() < deadline:
                    retry_at, report = db.execute(
                        "SELECT next_run, last_report FROM ticket_archive_policy"
                    ).fetchone()
                    if retry_at >= started + 28:
                        assert report is None
                        break
                    sleep(0.25)
                else:
                    raise AssertionError("preview failure did not persist a 30-second retry")
                # A request before the retry should leave its deadline intact.
                policy = signed(origin, signer, "GET", PROJECT + "/archive/policy")
                assert policy["next_run"] == retry_at and policy["last_report"] is None
                deadline = monotonic() + max(0, retry_at - time()) + 9
                while monotonic() < deadline:
                    report, = db.execute("SELECT last_report FROM ticket_archive_policy").fetchone()
                    if report is not None:
                        assert time() + 1 >= retry_at
                        return
                    sleep(0.25)
                raise AssertionError("preview never recovered at the persisted retry")


def exercise_compaction_approval(host, signer):
    with TemporaryDirectory(prefix="tix-archive-compaction-policy-") as state:
        with host(state) as origin:
            signed(origin, signer, "POST", PROJECT + "/bootstrap",
                   {"recipient": PHASE_REVIEWER}, expect=201)
        # Install a second explicit project root in the local fixture only.
        # Deployment-operator privilege alone must never authorize eviction.
        with closing(sqlite3.connect(project_db(state))) as db, db:
            db.executemany("""
                INSERT INTO grants(id,issuer,recipient,tree,branch,actions,delegable,depth)
                VALUES (?,'fixture',?,?,?,?,1,1)
            """, [
                (f"archive-fixture-root-{tree}", BUILDER, tree, f"/{tree}/", actions)
                for tree, actions in (("task", 7), ("spec", 3), ("history", 9))
            ])
        with host(state) as origin:
            route = "/archive/compaction"
            def call(method, path, body=None, **kwargs):
                kwargs.setdefault("actor", 2)
                return signed(origin, signer, method, PROJECT + path, body, **kwargs)

            assert call("GET", route) == {"configured": False}
            call("GET", route, actor=4, expect=403)
            settings = {"scope": "/task/", "interval_seconds": 20}
            generation = call("PUT", "/archive/policy", settings)["generation"]
            expiry = int(time()) + 180
            call("POST", "/archive/approve", {"generation": generation, "expires_at": expiry}, actor=3)
            call("POST", "/archive/resume", {})
            assert call("GET", route) == {"configured": False}
            config = {
                "expected_revision": 0, "preview_generation": generation,
                "settings": {"max_batch_items": 2, "max_batch_bytes": 8192,
                             "max_daily_items": 8, "max_daily_bytes": 32768, "baseline_unread": True},
            }
            call("PUT", route, config, actor=1, expect=403)
            state = call("PUT", route, config)
            pending = {"revision": state["revision"]}
            approval = {**pending, "expires_at": expiry, "acknowledge_eviction": True}
            assert state["paused"] and state["approved_until"] is None
            call("POST", route + "/resume", pending, expect=403)
            call("POST", route + "/approve", approval, expect=403)
            call("POST", route + "/approve", {**approval, "acknowledge_eviction": False}, actor=3, expect=400)
            call("POST", route + "/approve", {**approval, "expires_at": expiry + 1}, actor=3, expect=400)
            approved = call("POST", route + "/approve", approval, actor=3)
            assert approved["paused"]
            call("POST", route + "/resume", pending, expect=409)
            pending = {"revision": approved["revision"]}
            assert not call("POST", route + "/resume", pending)["paused"]
            assert call("POST", route + "/pause", pending)["paused"]
            assert not call("POST", route + "/resume", pending)["paused"]
            assert call("POST", route + "/revoke", pending, actor=3)["approved_until"] is None
            call("POST", route + "/resume", pending, expect=409)
            assert call("GET", route)["last_report"] is None



if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    # Older argparse compares the parsed value to the default to detect presence.
    # Bare --native must pass None to native() while still selecting the group.
    group.add_argument("--native", nargs="?", type=Path, default=argparse.SUPPRESS)
    group.add_argument("--worker", action="store_true")
    parser.add_argument("--signer", type=Path)
    args = parser.parse_args()
    host = suite_worker() if args.worker else lambda state: native(state, executable=args.native)
    signer = args.signer or build_signer()
    exercise(host, signer)
    exercise_retry(host, signer)
    exercise_compaction_approval(host, signer)
