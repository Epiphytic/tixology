"""Verify ordered RDF delivery on native SQLite or local workerd."""

import argparse
from base64 import b64decode
from contextlib import closing, contextmanager
from copy import deepcopy
from functools import partial
from hashlib import sha1, sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
import subprocess
from statistics import median, quantiles
from tempfile import NamedTemporaryFile, TemporaryDirectory
from threading import Barrier, Event, Lock, Thread
from time import monotonic, sleep

from rdf_mirror_capture import (
    GRAPH, MIRROR, PUBLISHER_SECRET, SCOPE, SIBLING, binding, capture_baseline, content, mirror_authority, write,
)
from rdf_revision_index import OPERATOR, PROJECT, build_signer, latest_schema_version, project_db, schema_version, signed_post
from run import native, worker


SEED = "1" * 40
FIXTURE_TOKEN = "disposable-fixture-token"
ROTATED_TOKEN = "rotated-fixture-token"
RECEIPT = "tixology/receipt.json"


class GitHub:
    def __init__(self, hold_first_head):
        self.lock = Lock()
        self.received_commit = Event()
        self.release_response = Event()
        self.divergent_head_read = Event()
        self.hold_first_head = hold_first_head
        self.stale_head = Event()
        self.release_head = Event()
        self.commit_race = None
        self.head_reads = 0
        self.head = (SEED, None, "seed")
        self.files = {}
        self.commits = []
        self.external = False
        self.mutations = 0
        self.credentials = FIXTURE_TOKEN
        self.rate_limit = False

    def read(self):
        with self.lock:
            self.head_reads += 1
            hold = self.hold_first_head and self.head_reads == 1
            oid, parent, message = self.head
            namespace = {"name": "tixology"} if self.files else None
            if self.external:
                self.divergent_head_read.set()
        if hold:
            self.stale_head.set()
            assert self.release_head.wait(20), "stale head latch did not release"
        return {"data": {"repository": {"ref": {"target": {
            "oid": oid, "message": message, "mirrorNamespace": namespace,
            "parents": {"nodes": [{"oid": parent}] if parent else []},
        }}}}}

    def apply(self, mutation):
        if self.commit_race:
            self.commit_race.wait(timeout=8)
        with self.lock:
            self.mutations += 1
            parent = mutation["expectedHeadOid"]
            if parent != self.head[0]:
                return {"errors": [{"message": "stale parent"}]}
            branch = mutation["branch"]
            assert branch["repositoryNameWithOwner"] == binding(OPERATOR)["repository"]
            assert branch["branchName"] == "refs/heads/" + binding(OPERATOR)["branch"]
            for deletion in mutation["fileChanges"]["deletions"]:
                del self.files[deletion["path"]]
            for addition in mutation["fileChanges"]["additions"]:
                self.files[addition["path"]] = b64decode(addition["contents"], validate=True)
            message = mutation["message"]["headline"]
            oid = sha1(f"{parent}\n{message}".encode()).hexdigest()
            self.head = (oid, parent, message)
            self.commits.append((self.head, self.files.copy()))
            if self.hold_first_head or len(self.commits) > 1:
                return {"data": {"createCommitOnBranch": {"commit": {"oid": oid}}}}
        # Apply the baseline, then lose the response. The host can die while
        # this request is still outstanding.
        self.received_commit.set()
        assert self.release_response.wait(30), "fixture latch did not release"
        return None

    def change_branch(self):
        with self.lock:
            self.head = ("e" * 40, self.head[0], "independent branch change")
            self.external = True


@contextmanager
def github_fixture(hold_first_head):
    github = GitHub(hold_first_head)

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            assert self.path == "/graphql"
            with github.lock:
                authorized = self.headers["Authorization"] == f"Bearer {github.credentials}"
                limited = github.rate_limit
            if not authorized or limited:
                self.send_response(429 if authorized else 401)
                self.end_headers()
                return
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if "query MirrorHead" in request["query"]:
                result = github.read()
            else:
                result = github.apply(request["variables"]["input"])
            if result is None:
                return
            body = json.dumps(result).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except BrokenPipeError:
                return

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield github, f"http://127.0.0.1:{server.server_port}/graphql"
        finally:
            github.release_response.set()
            github.release_head.set()
            server.shutdown()
            thread.join()


def eventually(read, predicate, seconds=22):
    deadline = monotonic() + seconds
    while monotonic() < deadline:
        value = read()
        if predicate(value):
            return value
        sleep(0.05)
    raise AssertionError(f"condition did not become true, last value {value!r}")


def checkpoints(db):
    with closing(sqlite3.connect(db, timeout=1)) as connection:
        return connection.execute(
            "SELECT confirmed_sequence,confirmed_sha,diverged,intent_message FROM rdf_mirror_delivery"
        ).fetchall()


def verify_history(github):
    assert len(github.commits) == 4
    parent = SEED
    for sequence, ((oid, previous, message), files) in enumerate(github.commits):
        assert previous == parent
        parent = oid
        receipt = json.loads(files[RECEIPT])
        assert receipt["sequence"] == sequence
        assert receipt["accepted_by"] == OPERATOR
        assert message == f'Tixology RDF mirror {receipt["event"]} {sha256(files[RECEIPT].rstrip()).hexdigest()}'
        (revision,) = receipt["revisions"]
        path = revision["path"]
        assert revision["version"] == sequence + 1
        if sequence == 3:
            assert receipt["operation"] == "delete" and path not in files
        else:
            assert files[path] == content(("baseline", "first", "second")[sequence]).encode()
            assert revision["sha256"] == sha256(files[path]).hexdigest()
    assert github.mutations == 4
    return parent


def verify_mixed_history(commits, events, publisher):
    payloads = [content(value).encode() for value in
                ("baseline", "second", "direct", "reviewed", "edit", "addition")] + [b"", None]
    tree = {}
    parent = SEED
    for event, data in zip(events, payloads, strict=True):
        seq = event["sequence"]
        snapshot, = event["snapshots"]
        source = snapshot["source"]
        version = snapshot["version"]
        assert len(commits) > seq, ("missing", seq, source, version)
        (oid, previous, message), files = commits[seq]
        receipt = json.loads(files[RECEIPT])
        assert receipt["sequence"] == seq, ("sequence", seq, source, version, receipt["sequence"])
        assert previous == parent, ("parent", seq)
        identity = json.dumps([GRAPH["destination"], source], separators=(",", ":")).encode()
        path = f"tixology/sources/{sha256(identity).hexdigest()}.ttl"
        revision = {"path": path, "version": version}
        if data is None:
            revision["operation"] = "delete"
            del tree[path]
        else:
            revision.update(operation="upsert", destination=GRAPH["destination"], source=source,
                            sha256=sha256(data).hexdigest())
            tree[path] = data
        assert receipt == {
            "sequence": seq, "event": event["event_id"], "operation": event["operation"],
            "accepted_by": publisher if seq == 0 else OPERATOR, "revisions": [revision],
        }, ("receipt", seq, receipt)
        tree[RECEIPT] = files[RECEIPT]
        digest = sha256(files[RECEIPT].rstrip()).hexdigest()
        assert message == f'Tixology RDF mirror {event["event_id"]} {digest}', ("message", seq)
        assert tree == files, ("tree", seq, source, version)
        parent = oid
    assert len(commits) == len(events), ("extra commits", len(commits))
    return parent


def exercise_mixed(start, state, signer, github):
    from rdf_mirror_mutations import exercise as capture

    publisher = subprocess.check_output(
        [signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": PUBLISHER_SECRET}, text=True,
    ).strip()
    capture(start, state / "disabled", signer, publisher, False)
    assert github.mutations == github.head_reads == 0
    # Create the delivery schema from the start, while keeping all events pending.
    with github.lock:
        github.rate_limit = True
    active = state / "enabled"
    events = capture(start, active, signer, publisher, True)
    assert github.mutations == 0
    with github.lock:
        github.rate_limit = False
    github.release_response.set()
    db = project_db(active)
    started = monotonic()
    with start(active) as origin:
        post = partial(signed_post, origin, signer, secret=PUBLISHER_SECRET)
        status = post(MIRROR + "/status", {"scope": SCOPE})
        post(MIRROR + "/retry", {"scope": SCOPE, "generation": status["generation"]})
        confirmed = eventually(lambda: checkpoints(db), lambda rows: rows and rows[0][0] == 7, 45)
        elapsed = monotonic() - started
        with github.lock:
            commits = deepcopy(github.commits)
        head = verify_mixed_history(commits, events, publisher)
        assert confirmed == [(7, head, 0, None)]
        # Negative control: a missing staged approval must fail at its own sequence.
        del commits[3]
        try:
            verify_mixed_history(commits, events, publisher)
        except AssertionError as error:
            assert error.args == (("sequence", 3, "reviewed", 1, 4),), error
        else:
            raise AssertionError("missing staged approval accepted")

    with start(active) as origin:
        post = partial(signed_post, origin, signer, secret=PUBLISHER_SECRET)
        current = post(MIRROR + "/status", {"scope": SCOPE})
        assert current["delivery"] == "current" and current["confirmed_sha"] == head
        assert current["backlog"] == 0 and current["confirmed_sequence"] == 7
        assert post(MIRROR + "/pending", {"scope": SCOPE})["events"] == []
        assert checkpoints(db) == confirmed
    assert github.mutations == 8 and github.received_commit.is_set()
    assert verify_mixed_history(github.commits, events, publisher) == head
    print(f"Eight mixed commits confirmed in {elapsed:.2f}s and unchanged after restart")


def exercise(start, state, signer, github):
    with start(state, crash_on_exit=True) as origin:
        post = partial(signed_post, origin, signer)
        post("/bootstrap", {"recipient": OPERATOR}, status=201)
        write(post, "baseline")
        post(MIRROR + "/bind", binding(OPERATOR))
        assert github.received_commit.wait(12), "publisher did not send the baseline"
        db = project_db(state)
        stall_start = monotonic()
        samples = []
        for value in ("first", "second"):
            started = monotonic()
            write(post, value)
            samples.append((monotonic() - started) * 1000)
        post(MIRROR + "/delete", {**GRAPH, "expected_version": 3})
        waiting = post(MIRROR + "/pending", {"scope": SCOPE})
        stalled_ms = (monotonic() - stall_start) * 1000
        assert stalled_ms < 5000, stalled_ms
        assert [event["sequence"] for event in waiting["events"]] == [0, 1, 2, 3]
        assert checkpoints(db)[0][0] == -1
    github.release_response.set()

    drain_start = monotonic()
    with start(state) as origin:
        # No public request wakes this restart.
        confirmed = eventually(lambda: checkpoints(db), lambda rows: rows and rows[0][0] == 3)
        drain_seconds = monotonic() - drain_start
        assert confirmed == [(3, verify_history(github), 0, None)]
        post = partial(signed_post, origin, signer)
        assert post(MIRROR + "/pending", {"scope": SCOPE})["events"] == []
        github.change_branch()
        write(post, "after independent change")
        assert github.divergent_head_read.wait(8)
        eventually(lambda: checkpoints(db), lambda rows: rows[0][2] == 1)
        assert github.mutations == 4
        assert [e["sequence"] for e in post(MIRROR + "/pending", {"scope": SCOPE})["events"]] == [4]
        status = post(MIRROR + "/status", {"scope": SCOPE})
        assert status["delivery"] == "diverged"
        assert status["baseline_sequence"] == 0
        assert status["last_sequence"] == 4
        assert status["confirmed_sequence"] == 3
        assert status["confirmed_sha"] == confirmed[0][1]
        assert status["backlog"] == 1
        assert FIXTURE_TOKEN not in json.dumps(status)
        retry = {"scope": SCOPE, "generation": status["generation"]}
        post(MIRROR + "/status", {"scope": SCOPE}, secret=PUBLISHER_SECRET, status=403)
        post(MIRROR + "/retry", retry, secret=PUBLISHER_SECRET, status=403)
        post(MIRROR + "/retry", {**retry, "generation": "stale"}, status=409)
        assert checkpoints(db)[0][2] == 1
        with github.lock:
            github.head = github.commits[-1][0]
        post(MIRROR + "/retry", retry)
        eventually(lambda: checkpoints(db), lambda rows: rows[0][0] == 4)
        assert github.mutations == 5
        status = post(MIRROR + "/status", {"scope": SCOPE})
        assert status["delivery"] == "current" and status["backlog"] == 0
    print(f"2 stalled writes, p50 {median(samples):.2f} ms, max {max(samples):.2f} ms")
    print(f"Recovered baseline and drained 3 more events after restart in {drain_seconds:.2f} s")


def exercise_competition(start, state, signer, github):
    with start(state) as origin:
        post = partial(signed_post, origin, signer)
        post("/bootstrap", {"recipient": OPERATOR}, status=201)
        write(post, "baseline")
        post(MIRROR + "/bind", binding(OPERATOR))
        assert github.stale_head.wait(8)
        db = project_db(state)
        with start(state):
            eventually(lambda: checkpoints(db), lambda rows: rows and rows[0][0] == 0)
            github.release_head.set()
            # Both hosts now prepare the same event before either remote write.
            github.commit_race = Barrier(2)
            write(post, "competing publishers")
            confirmed = eventually(lambda: checkpoints(db), lambda rows: rows[0][0] == 1)
            assert len(github.commits) == 2
            assert github.mutations == 3
            assert confirmed == [(1, github.commits[1][0][0], 0, None)]
            assert github.commits[1][0][1] == github.commits[0][0][0]
    print("Two native publishers recovered a stale head read and made one ordered commit per event")


def exercise_authority(start, state, signer, github):
    with start(state) as origin:
        post = partial(signed_post, origin, signer)
        publisher = subprocess.check_output(
            [signer, "pubkey"],
            env={**os.environ, "TIXOLOGY_SECRET_KEY": PUBLISHER_SECRET},
            text=True,
        ).strip()
        capture_baseline(post, publisher)
        assert github.stale_head.wait(12)
        mirror_authority(post, publisher, False)
        github.release_head.set()
        eventually(lambda: github.head_reads, lambda reads: reads >= 3)
        assert github.mutations == 0, "the publisher sent graph bytes after authority changed"
        mirror_authority(post, publisher, True)
        db = project_db(state)
        eventually(lambda: checkpoints(db), lambda rows: rows and rows[0][0] >= 0)
    print("The publisher rechecked binding authority after the remote head read")


def exercise_withdrawal(start, state, signer, github):
    with start(state) as origin:
        post = partial(signed_post, origin, signer)
        publisher = subprocess.check_output(
            [signer, "pubkey"],
            env={**os.environ, "TIXOLOGY_SECRET_KEY": PUBLISHER_SECRET},
            text=True,
        ).strip()
        post("/bootstrap", {"recipient": OPERATOR}, status=201)
        for grant, branch in [("mirror-read", SCOPE), ("mirror-private", SIBLING["destination"])]:
            post("/grants", {
                "id": grant, "parent_id": "root-spec", "recipient": publisher,
                "branch": branch, "actions": ["read"], "delegable": False,
            }, status=201)
        post("/nodes", {"id": "private-node", "path": SIBLING["destination"], "title": "Private"},
             status=201)
        post("/imports", {
            **GRAPH, "format": "turtle",
            "content": f"<urn:s> <urn:p> <urn:tixology:node:{PROJECT.rsplit('/', 1)[1]}:private-node> .",
        })
        mirror_authority(post, publisher, True)
        post(MIRROR + "/bind", binding(publisher), secret=PUBLISHER_SECRET)
        assert github.stale_head.wait(12)
        post("/grants/mirror-private/revoke", {})
        post(MIRROR + "/delete", {**GRAPH, "expected_version": 1})
        github.release_head.set()
        eventually(lambda: github.head_reads, lambda reads: reads >= 4)
        db = project_db(state)
        assert checkpoints(db) == [(-1, SEED, 0, None)]
        assert github.mutations == 0
        post(MIRROR + "/pending", {"scope": SCOPE}, status=403, secret=PUBLISHER_SECRET)
        pending = post(MIRROR + "/pending", {"scope": SCOPE, "after_sequence": 0},
                       secret=PUBLISHER_SECRET)
        assert [(e["sequence"], e["operation"]) for e in pending["events"]] == [(1, "withdraw")]
    print("A permanently unreadable event and its later withdrawal stayed queued without publication")


def exercise_large(start, state, signer, github):
    sources = 64
    payload = "m" * (60 * 1024)
    with start(state) as origin:
        post = partial(signed_post, origin, signer)
        post("/bootstrap", {"recipient": OPERATOR}, status=201)
        expected = {}
        for index in range(sources):
            graph = {**GRAPH, "source": f"large-{index}"}
            value = f"{index}-{payload}"
            write(post, value, graph)
            expected[graph["source"]] = content(value).encode()
        extra = {**GRAPH, "source": "extra"}
        for index in range(5):
            write(post, payload, {**extra, "source": f"extra-{index}"})
        post(MIRROR + "/bind", binding(OPERATOR), status=429)
        for index in range(5):
            post(MIRROR + "/delete", {**extra, "source": f"extra-{index}", "expected_version": 1})
        started = monotonic()
        post(MIRROR + "/bind", binding(OPERATOR))
        assert github.received_commit.wait(12)
        with github.lock:
            assert len(github.commits) == 1
            receipt = json.loads(github.files[RECEIPT])
            assert len(receipt["revisions"]) == sources
            for revision in receipt["revisions"]:
                data = expected[revision["source"]]
                assert github.files[revision["path"]] == data
                assert revision["sha256"] == sha256(data).hexdigest()
        github.release_response.set()
        eventually(lambda: checkpoints(project_db(state)), lambda rows: rows and rows[0][0] == 0)
        print(f"Baseline {sum(map(len, expected.values()))} bytes across {sources} sources "
              f"confirmed in {monotonic() - started:.2f} s. Oversized baseline rejected.")


def exercise_profile(start, state, signer, github):
    size = 64
    with start(state) as origin:
        post = partial(signed_post, origin, signer)
        post("/bootstrap", {"recipient": OPERATOR}, status=201)

        def measure(label):
            timings = []
            for index in range(size):
                started = monotonic()
                write(post, f"{label}-{index}")
                timings.append((monotonic() - started) * 1000)
            print(f"{label}: {size} one-triple writes, p50={median(timings):.2f} ms "
                  f"p95={quantiles(timings, n=20, method='inclusive')[18]:.2f} ms")

        measure("disabled")
        post(MIRROR + "/bind", binding(OPERATOR))
        assert github.received_commit.wait(12)
        measure("stalled")
        assert github.mutations == 1
        started = monotonic()
        github.release_response.set()
        db = project_db(state)
        eventually(lambda: checkpoints(db), lambda rows: rows and rows[0][0] == size, seconds=45)
        elapsed = monotonic() - started
        print(f"Recovered the baseline and drained {size} events in {elapsed:.2f} s "
              f"({size / elapsed:.2f} events/s with a 1 s fixture interval)")
        measure("enabled")


def exercise_rotation(args, url, state, signer, github):
    with fixture_host(args, url) as start, start(state) as origin:
        post = partial(signed_post, origin, signer)
        post("/bootstrap", {"recipient": OPERATOR}, status=201)
        write(post, "baseline")
        with github.lock:
            github.rate_limit = True
        post(MIRROR + "/bind", binding(OPERATOR))
        status = lambda: post(MIRROR + "/status", {"scope": SCOPE})
        limited = eventually(status, lambda result: result["last_error"] == "rate_limited")
        assert limited["retry_at"] > 0
        with github.lock:
            github.rate_limit = False
            github.credentials = ROTATED_TOKEN
        write(post, "during rate limit")
        denied = eventually(status, lambda result: result["last_error"] == "credentials_denied")
        assert denied["backlog"] == 2 and github.mutations == 0

    with fixture_host(args, url, ROTATED_TOKEN) as start, start(state) as origin:
        post = partial(signed_post, origin, signer)
        post(MIRROR + "/retry", {"scope": SCOPE, "generation": denied["generation"]})
        assert github.received_commit.wait(12)
        github.release_response.set()
        status = lambda: post(MIRROR + "/status", {"scope": SCOPE})
        current = eventually(status, lambda result: result["delivery"] == "current")
        assert current["last_error"] is None and current["retry_at"] is None
        assert current["confirmed_sequence"] == 1 and github.mutations == 2
        assert all(token not in json.dumps(current) for token in (FIXTURE_TOKEN, ROTATED_TOKEN))
    print("Rate limit, credential expiry and restart with a rotated token preserved both events")


def exercise_corrupt_restore(start, state, signer, github):
    with start(state) as origin:
        post = partial(signed_post, origin, signer)
        post("/bootstrap", {"recipient": OPERATOR}, status=201)
        write(post, "baseline")
        post(MIRROR + "/bind", binding(OPERATOR))
        assert github.stale_head.wait(12)
        db = project_db(state)
        with closing(sqlite3.connect(db, timeout=5)) as connection, connection:
            original, = connection.execute(
                "SELECT inline_turtle FROM rdf_mirror_snapshots WHERE scope=? AND sequence=0",
                (SCOPE,),
            ).fetchone()
            connection.execute(
                "UPDATE rdf_mirror_snapshots SET inline_turtle='invalid RDF' WHERE scope=? AND sequence=0",
                (SCOPE,),
            )
        github.release_head.set()
        status = partial(post, MIRROR + "/status", {"scope": SCOPE})
        blocked = eventually(status, lambda result: result["last_error"] == "snapshot_unavailable")
        assert blocked["backlog"] == 1 and github.mutations == 0
        assert "invalid RDF" not in json.dumps(blocked)

    with closing(sqlite3.connect(db)) as connection, connection:
        connection.execute(
            "UPDATE rdf_mirror_snapshots SET inline_turtle=? WHERE scope=? AND sequence=0",
            (original, SCOPE),
        )
    with start(state) as origin:
        post = partial(signed_post, origin, signer)
        post(MIRROR + "/retry", {"scope": SCOPE, "generation": blocked["generation"]})
        status = partial(post, MIRROR + "/status", {"scope": SCOPE})
        eventually(status, lambda result: result["delivery"] == "current")
        assert github.mutations == 1
        _, files = github.commits[0]
        revision, = json.loads(files[RECEIPT])["revisions"]
        assert files[revision["path"]] == original.encode()
        post(MIRROR + "/unbind", {"scope": SCOPE})
        post(MIRROR + "/bind", binding(OPERATOR))
        post(MIRROR + "/retry", {"scope": SCOPE, "generation": blocked["generation"]}, status=409)
    print("Corrupt durable snapshot stayed queued until restore. Rebinding rejected a stale retry.")


def exercise_migration_guard(inactive, start, state, signer, github):
    with inactive(state) as origin:
        post = partial(signed_post, origin, signer)
        post("/bootstrap", {"recipient": OPERATOR}, status=201)
        write(post, "existing project")
        post(MIRROR + "/bind", binding(OPERATOR))
    with start(state) as origin:
        post = partial(signed_post, origin, signer)
        assert post(MIRROR + "/pending", {"scope": SCOPE})["events"][0]["sequence"] == 0
        status = post(MIRROR + "/status", {"scope": SCOPE})
        assert status["delivery"] == "disabled" and status["backlog"] == 1
        post(MIRROR + "/retry", {"scope": SCOPE, "generation": status["generation"]}, status=409)
        with closing(sqlite3.connect(project_db(state))) as db:
            assert schema_version(db) == latest_schema_version()
            assert db.execute(
                "SELECT 1 FROM sqlite_schema WHERE name='rdf_mirror_delivery'"
            ).fetchone() is None
            assert "accepted_by" not in {row[1] for row in db.execute("PRAGMA table_info(rdf_mirror_events)")}
        assert github.mutations == 0
    print("Fixture opt-in left the existing project schema and queued baseline unchanged")


@contextmanager
def fixture_host(args, url, token=FIXTURE_TOKEN):
    opt_in = json.dumps([{
        "project": PROJECT.rsplit("/", 1)[1], "repository": binding(OPERATOR)["repository"],
        "branch": binding(OPERATOR)["branch"], "base_sha": SEED, "token": token,
    }])
    env = {"TIXOLOGY_GITHUB_MIRROR_TARGETS": opt_in, "TIXOLOGY_GITHUB_MIRROR_FIXTURE_URL": url}
    if url is None:
        env = {}
    if args.host == "native":
        base = {name: value for name, value in os.environ.items()
                if name not in ("TIXOLOGY_GITHUB_MIRROR_TARGETS", "TIXOLOGY_GITHUB_MIRROR_FIXTURE_URL")}
        yield partial(native, executable=args.native, environment={**base, **env})
    else:
        with NamedTemporaryFile(mode="w", suffix=".toml", dir=args.worker_config.parent) as config:
            original = (
                args.worker_config.read_text()
                .replace('[build]\ncommand = "worker-build --release --locked"\n', "")
            )
            assert "[vars]" not in original
            config.write(original + "\n[vars]\n")
            for key, value in env.items():
                config.write(f"{key} = {json.dumps(value)}\n")
            config.flush()
            yield partial(worker, config=Path(config.name))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--native", type=lambda p: Path(p).resolve())
    parser.add_argument("--worker-config", type=lambda p: Path(p).resolve())
    parser.add_argument("--signer", type=lambda p: Path(p).resolve())
    scenario_args = parser.add_mutually_exclusive_group()
    scenario_args.add_argument("--mixed", action="store_true")
    scenario_args.add_argument("--competition", action="store_true")
    scenario_args.add_argument("--authority", action="store_true")
    scenario_args.add_argument("--profile", action="store_true")
    scenario_args.add_argument("--withdrawal", action="store_true")
    scenario_args.add_argument("--large", action="store_true")
    scenario_args.add_argument("--migration-guard", action="store_true")
    scenario_args.add_argument("--rotation", action="store_true")
    scenario_args.add_argument("--corrupt-restore", action="store_true")
    args = parser.parse_args()
    if not (args.native if args.host == "native" else args.worker_config):
        parser.error("supply a mirror-fixture build for the requested host")
    if args.competition and args.host != "native":
        parser.error("the two-process case requires a native SQLite database")
    signer = args.signer or build_signer()
    scenario = exercise
    if args.mixed:
        scenario = exercise_mixed
    elif args.competition:
        scenario = exercise_competition
    elif args.authority:
        scenario = exercise_authority
    elif args.profile:
        scenario = exercise_profile
    elif args.withdrawal:
        scenario = exercise_withdrawal
    elif args.large:
        scenario = exercise_large
    elif args.corrupt_restore:
        scenario = exercise_corrupt_restore
    hold_first_head = args.competition or args.authority or args.withdrawal or args.corrupt_restore
    with TemporaryDirectory(prefix="tix-rdf-delivery-") as temp, github_fixture(hold_first_head) as (github, url):
        directory = Path(temp)
        if args.host == "workerd":
            os.environ["CLOUDFLARE_CF_FETCH_ENABLED"] = "false"
            os.environ["CLOUDFLARE_DEV_REGISTRY_PATH"] = str(directory / "registry")
            os.environ["WRANGLER_LOG_PATH"] = str(directory / "logs")
        if args.rotation:
            exercise_rotation(args, url, directory / "database", signer, github)
        else:
            with fixture_host(args, url) as start:
                if args.migration_guard:
                    with fixture_host(args, None) as inactive:
                        exercise_migration_guard(inactive, start, directory / "database", signer, github)
                else:
                    scenario(start, directory / "database", signer, github)
