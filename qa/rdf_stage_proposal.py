"""Check signed staged RDF proposal review on a disposable local host."""

import argparse
from base64 import b64decode
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
import json
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from threading import Barrier
from time import monotonic
from urllib.parse import urlsplit

from rdf_revision_index import (
    DESTINATION, OPERATOR, PROJECT, ROUTE, SECRET, authorize, build_signer, manifest, pack,
    project_db, schema_version, signed_post,
)
from rdf_stage import hosted
from run import native, worker


AUTHOR = f"{2:064x}"
REVIEWER = f"{3:064x}"
UNSCOPED = f"{4:064x}"
REVOKED = f"{5:064x}"
OTHER_REVIEWER = f"{6:064x}"
BINDING = {"destination": DESTINATION, "source": "proposal-review"}
OLD = [b"<urn:old> <urn:p> <urn:o> .\n"]


def signed_get(origin, signer, route, secret, status=200):
    address = urlsplit(origin)
    target = PROJECT + route
    credential = authorize(signer, origin, "GET", target, b"", secret)
    with closing(HTTPConnection(address.hostname, address.port, timeout=30)) as connection:
        connection.request("GET", target, headers={"Authorization": credential})
        response = connection.getresponse()
        data = response.read()
        assert response.status == status, (route, response.status, data[:300])
        return json.loads(data)


def public_key(signer, secret):
    return subprocess.check_output(
        [signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": secret}, text=True,
    ).strip()


def seed_previous(host, state, signer, **options):
    with host(state, **options) as origin:
        signed_post(origin, signer, "/bootstrap", {"recipient": OPERATOR}, 201)
        signed_post(origin, signer, "/imports", {
            **BINDING, "format": "turtle", "content": OLD[0].decode(),
        })
        signed_post(origin, signer, "/nodes", {
            "id": "upgrade-task", "path": "/task/upgrade-task/", "title": "Original task",
        }, 201)
        ordinary_proposal = signed_post(origin, signer, "/proposals", {
            "kind": "ticket_edit", "target_id": "upgrade-task",
            "expected_version": 1, "title": "Proposed task title",
        }, 201)
    with closing(sqlite3.connect(project_db(state))) as db:
        assert schema_version(db) == 55
    return ordinary_proposal


def exercise(host, state, signer, *, prior_proposal=None, boundary=False, **options):
    upgrade = prior_proposal is not None
    if boundary:
        revised = pack(
            f'<urn:replacement:{i:05d}> <urn:p> "{"x" * 209}" .\n'.encode()
            for i in range(8192)
        )
    else:
        revised = pack(f"<urn:replacement:{i}> <urn:p> <urn:o> .\n".encode() for i in range(257))
    declined_graph = [b"<urn:rejected> <urn:p> <urn:o> .\n"]
    stale_graph = [b"<urn:stale> <urn:p> <urn:o> .\n"]
    intervening_graph = [b"<urn:intervening> <urn:p> <urn:o> .\n"]
    validation_calls = []
    diff_sizes = []
    started = monotonic()

    with hosted(host, state, **options) as (_, origin, restart):
        def post(route, payload, status=200, **kw):
            return signed_post(origin, signer, route, payload, status, **kw)

        def get(route, secret, status=200):
            return signed_get(origin, signer, route, secret, status)

        def prepare(version, parts, *, proposal=False, secret=None):
            scope = {"secret": secret} if secret else {}
            start = post(ROUTE, {
                **BINDING, "expected_version": version, "manifest": manifest(parts),
                **({"mode": "proposal"} if proposal else {"policy": "trust_import"}),
            }, **scope)
            transfer = f"{ROUTE}/{start['id']}"
            assert start["missing"] == list(range(len(parts)))
            for number, part in reversed(list(enumerate(parts))):
                post(f"{transfer}/parts/{number}", part, **scope)
            if proposal:
                post(f"{transfer}/commit", {}, 409, **scope)
            for count in range(1, 513 if boundary else 33):
                progress = post(f"{transfer}/advance", {}, **scope)
                assert progress["missing"] == []
                if progress["validated"]:
                    validation_calls.append(count)
                    return f"{transfer}/commit"
            raise AssertionError(f"{start['id']} validation did not complete")

        def check_diff(proposal):
            before, after = [], []
            route = f"{proposal}/diff"
            for _ in revised:
                page = get(route, REVIEWER)
                diff_sizes.append(len(json.dumps(page).encode()))
                if page["before"] is not None:
                    before.append(page["before"].encode())
                if page["after"] is not None:
                    after.append(page["after"].encode())
                if page["next"] is None:
                    break
                route = f"{proposal}/diff?after={page['next']}"
            else:
                raise AssertionError("proposal diff did not finish within the transport part count")
            assert set(b"".join(before).splitlines()) == set(OLD[0].splitlines())
            assert set(b"".join(after).splitlines()) == set(b"".join(revised).splitlines())

        if upgrade:
            assert get(f"/proposals/{prior_proposal['id']}", SECRET) == prior_proposal
        else:
            post("/bootstrap", {"recipient": OPERATOR}, 201)
        for name, secret, actions in (
            ("rdf-suggest", AUTHOR, ["read", "suggest"]),
            ("rdf-approve", REVIEWER, ["read", "approve"]),
            ("rdf-revocable", REVOKED, ["read", "approve"]),
            ("rdf-other-approve", OTHER_REVIEWER, ["read", "approve"]),
        ):
            post("/grants", {
                "id": name, "parent_id": "root-spec", "recipient": public_key(signer, secret),
                "branch": DESTINATION, "actions": actions,
            }, 201)

        if not upgrade:
            assert post(prepare(0, OLD), {})["version"] == 1
        commit = prepare(1, revised, proposal=True, secret=AUTHOR)
        credential = authorize(signer, origin, "POST", PROJECT + commit, b"{}", AUTHOR)
        post(commit, {}, secret=AUTHOR, authorization=credential, discard_receipt=True)
        restart()
        receipt = post(commit, {}, secret=AUTHOR, authorization=credential)
        proposal = f"/proposals/{receipt['result']['proposal']}"
        assert receipt == post(commit, {}, secret=AUTHOR, authorization=credential)
        pending = get(proposal, REVIEWER)
        assert pending["outcome"] == "pending"
        assert get("/proposals", REVIEWER)["proposals"] == [pending]
        get(f"{proposal}/diff", UNSCOPED, 404)
        post(f"{proposal}/approve", {}, 404, secret=AUTHOR)
        check_diff(proposal)
        cursor = get(f"{proposal}/diff", REVOKED)["next"]
        assert cursor is not None
        post("/grants/rdf-revocable/revoke", {})
        missing = get(f"/proposals/{'f' * 64}/diff?after={cursor}", REVOKED, 404)
        assert get(f"{proposal}/diff?after={cursor}", REVOKED, 404) == missing
        assert post(f"{ROUTE}/version", BINDING)["version"] == 1
        assert post("/exports/turtle", {**BINDING, "mode": "import"}).splitlines() == OLD[0].splitlines()

        approvals = f"{proposal}/approve"
        gate = Barrier(2)
        reviewers = [REVIEWER, OTHER_REVIEWER]
        credentials = {
            secret: authorize(signer, origin, "POST", PROJECT + approvals, b"{}", secret)
            for secret in reviewers
        }

        def approve(secret):
            gate.wait(timeout=5)
            return secret, post(approvals, {}, (200, 409), authorization=credentials[secret])

        approval_started = monotonic()
        with ThreadPoolExecutor(max_workers=2) as pool:
            decisions = list(pool.map(approve, reviewers))
        approval_ms = (monotonic() - approval_started) * 1000
        [(winner, decision)] = [(secret, reply) for secret, reply in decisions
                                if reply.get("outcome") == "approved"]
        assert [reply["error"] for _, reply in decisions if "error" in reply] == ["proposal already reviewed"]
        assert decision["reviewer"] == public_key(signer, winner)
        winning_event = json.loads(b64decode(credentials[winner].split()[1]))["id"]
        assert decision["resulting_revisions"] == [{**BINDING, "version": 2}]
        assert post(approvals, {}, secret=winner) == decision
        assert post(commit, {}, secret=AUTHOR, authorization=credential) == receipt
        assert post(f"{ROUTE}/version", BINDING)["version"] == 2
        for number, part in enumerate(revised):
            selector = {**BINDING, "version": 2, "part": number}
            assert post(f"{ROUTE}/read", selector)["turtle"].encode() == part

        second = prepare(2, declined_graph, proposal=True, secret=AUTHOR)
        rejected_receipt = post(second, {}, secret=AUTHOR)
        rejected_proposal = f"/proposals/{rejected_receipt['result']['proposal']}"
        declined = post(f"{rejected_proposal}/reject", {}, secret=REVIEWER)
        assert declined["outcome"] == "rejected"
        assert post(f"{rejected_proposal}/reject", {}, secret=REVIEWER) == declined
        get(f"{rejected_proposal}/diff", REVIEWER, 404)
        assert not get("/proposals", REVIEWER)["proposals"]
        assert post(f"{ROUTE}/version", BINDING)["version"] == 2

        third = prepare(2, stale_graph, proposal=True, secret=AUTHOR)
        stale_receipt = post(third, {}, secret=AUTHOR)
        stale_proposal = f"/proposals/{stale_receipt['result']['proposal']}"
        assert post(prepare(2, intervening_graph), {})["version"] == 3
        first_page = get(f"{stale_proposal}/diff", REVIEWER)
        assert set(first_page["before"].encode().splitlines()) <= set(b"".join(revised).splitlines())
        assert first_page["after"].encode().splitlines() == stale_graph[0].splitlines()
        assert post(f"{stale_proposal}/approve", {}, secret=REVIEWER)["outcome"] == "stale"
        assert post(f"{ROUTE}/version", BINDING)["version"] == 3
        selector = {**BINDING, "version": 3, "part": 0}
        assert post(f"{ROUTE}/read", selector)["turtle"].encode() == intervening_graph[0]

    with closing(sqlite3.connect(project_db(state))) as db:
        # The same signed request recovers the proposal without a second event.
        event = json.loads(b64decode(credential.split()[1]))
        assert db.execute("SELECT count(*) FROM consumed_events WHERE id=?", (event["id"],)).fetchone() == (1,)
        assert db.execute("SELECT count(*) FROM proposals").fetchone() == (3 + int(upgrade),)
        current_schema = schema_version(db)
        assert current_schema >= 56
        assert db.execute(
            "SELECT version FROM rdf_publications WHERE source=? ORDER BY version",
            (BINDING["source"],),
        ).fetchall() == ([(2,), (3,)] if upgrade else [(1,), (2,), (3,)])
        assert db.execute(
            "SELECT actor,event_id FROM rdf_publications WHERE source=? AND version=2",
            (BINDING["source"],),
        ).fetchone() == (decision["reviewer"], winning_event)

    print(json.dumps({
        "revised_statements": sum(part.count(b"\n") for part in revised),
        "upload_bytes": sum(map(len, revised)),
        "upload_parts": len(revised),
        "largest_upload_part_bytes": max(map(len, revised)),
        "advance_calls": validation_calls,
        "largest_diff_page_bytes": max(diff_sizes),
        "approval_race_ms": round(approval_ms, 2),
        "schema": f"55 to {current_schema}" if upgrade else current_schema,
        "elapsed_ms": round((monotonic() - started) * 1000),
    }), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--signer", type=Path)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--previous-native", type=Path)
    parser.add_argument("--previous-worker-config", type=Path)
    parser.add_argument("--boundary", action="store_true")
    args = parser.parse_args()
    host, options = (native, {"executable": args.native}) if args.host == "native" else (
        worker, {"config": args.worker_config},
    )
    signer = args.signer or build_signer()
    with TemporaryDirectory(prefix="tix-stage-proposal-") as state:
        state = Path(state)
        previous = {"executable": args.previous_native} if args.host == "native" else {
            "config": args.previous_worker_config,
        }
        prior_proposal = (
            seed_previous(host, state, signer, **previous)
            if any(value is not None for value in previous.values())
            else None
        )
        exercise(host, state, signer, prior_proposal=prior_proposal, boundary=args.boundary, **options)
