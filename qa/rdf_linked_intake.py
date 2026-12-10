"""Exercise the signed linked claim protocol through native SQLite and local workerd."""

import argparse
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from statistics import median
import tempfile
from threading import Thread
from time import monotonic

from rdf_neighborhood import PROJECT, RELATION, ROOT, check_schema, commands
from run import native, worker


TASK = "linked-fixture"
ROUTE = f"/tasks/{TASK}/intake/linked"
REPOSITORY = "/spec/repository/"
PROJECT_SPEC = "/spec/project/"
EXPECTED = [ROOT, "urn:fixture:a", "urn:fixture:b", "urn:fixture:c"]


def fixture(cli, origin, directory):
    command, post, _ = commands(cli, origin, directory)
    reader = command(2, "pubkey", text=True)
    command(1, "bootstrap")
    for name, parent, branch, actions in (
        ("fixture-task", "root-task", "/task/fixture/", ["read", "claim"]),
        ("fixture-repo", "root-spec", REPOSITORY, ["read"]),
        ("fixture-project", "root-spec", PROJECT_SPEC, ["read"]),
    ):
        post(1, "/grants", {"id": name, "parent_id": parent, "branch": branch,
                           "recipient": reader, "actions": actions, "delegable": False})
    post(1, "/nodes", {"id": TASK, "path": "/task/fixture/", "title": "Linked fixture"})

    def publish(destination, source, lines):
        return post(1, "/imports", {
            "destination": destination, "source": source, "format": "turtle",
            "policy": "trust_import", "content": "\n".join(lines),
        })

    publish(REPOSITORY, "repositories", [
        f"<{ROOT}> <{RELATION}> <urn:fixture:a> .",
        f"<{ROOT}> <{RELATION}> <urn:fixture:b> .",
        f"<{ROOT}> <{RELATION}> <https://fixture.invalid/no-network> .",
        f"<{ROOT}> <urn:fixture:title> \"root\" .",
        '<urn:fixture:a> <urn:fixture:title> "a" .',
        '<urn:fixture:b> <urn:fixture:title> "b" .',
    ])
    publish(PROJECT_SPEC, "linked-rules", [
        f"<urn:fixture:a> <{RELATION}> <urn:fixture:c> .",
        f"<urn:fixture:b> <{RELATION}> <urn:fixture:c> .",
        f"<urn:fixture:c> <{RELATION}> <{ROOT}> .",
    ])
    publish("/spec/private/", "hidden-sibling", [
        f"<{ROOT}> <{RELATION}> <urn:fixture:hidden> .",
        "<urn:fixture:hidden> <urn:fixture:title> \"hidden\" .",
    ])
    return command, post, publish


def check_legacy(cli, origin, directory):
    command, _, _ = fixture(cli, origin, directory)
    claim = command(2, "claim-next", "--linked-intake", "--lease-seconds", "90")
    assert claim["task"]["id"] == TASK
    assert "neighborhood" not in claim["intake"]
    assert len(claim["intake"]["project_ontologies"]) == 2


def verify_no_external_fetch(publish, intake, query):
    requests = []

    class Trap(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            self.send_error(404)

        def log_message(self, *_):
            pass

    root = "urn:fixture:no-fetch"
    with ThreadingHTTPServer(("127.0.0.1", 0), Trap) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            publish(REPOSITORY, "external-reference", [
                f"<{root}> <{RELATION}> <http://127.0.0.1:{server.server_port}/rdf> .",
            ])
            result = intake(**{**query, "root": root})
            assert [entity["iri"] for entity in result["entities"]] == [root]
        finally:
            server.shutdown()
            thread.join()
    assert requests == [], requests


def exercise(cli, origin, directory):
    command, post, publish = fixture(cli, origin, directory)

    def intake(**options):
        return post(2, ROUTE, options)["neighborhood"]

    def entities(page):
        return [entity["iri"] for entity in page["entities"]]

    claim = command(2, "claim-next", "--linked-intake", "--lease-seconds", "120")
    assert claim["task"]["id"] == TASK
    assert claim["intake_route"] == ROUTE
    assert claim["context_route"] == f"/tasks/{TASK}/context/linked"
    assert not claim["context"]["project_ontologies"]
    assert "project_ontologies" not in claim["intake"]
    for field in ("claim_id", "generation", "revision"):
        assert claim[field] == claim["intake"][field]
    assert claim["intake"]["selection"]["depth"] == 1
    binding = directory / "turn-binding.json"
    binding.write_text(json.dumps({
        "project": PROJECT, "ticket": TASK, "origin": origin,
        "signer": command(2, "pubkey", text=True), "claim": claim["claim_id"],
        "generation": claim["generation"], "intake_format": claim["intake"]["format"],
    }))
    bound = command(2, "claim-next", binding=binding)
    assert bound["view"] == "bound" and "token" not in bound
    assert bound["intake"] == claim["intake"]
    assert bound["context"] == claim["context"]
    exact = {"root": ROOT, "predicates": [RELATION], "direction": "outgoing", "depth": 2}
    assert entities(intake(**{**exact, "depth": 0})) == EXPECTED[:1]
    assert entities(intake(**{**exact, "depth": 1})) == EXPECTED[:3]
    times = []
    for _ in range(5):
        started = monotonic()
        complete = intake(**exact)
        times.append((monotonic() - started) * 1_000)
    assert entities(complete) == EXPECTED
    assert [entity["depth"] for entity in complete["entities"]] == [0, 1, 1, 2]
    parity = command(2, "neighborhood", ROOT, "--predicate", RELATION, "--depth", "2")
    assert complete == parity
    legacy = command(2, "request", "GET", f"/tasks/{TASK}/intake")
    for source in legacy["project_ontologies"]:
        exported = command(2, "request", "POST", "/exports/turtle", "--json", "-",
                           payload={"mode": "import", "destination": source["destination"],
                                    "source": source["source"]}, text=True)
        assert source["turtle"].strip() == exported

    first = intake(**exact, page_size=2)
    assert entities(first) == EXPECTED[:2] and first["sha256"] is None
    continuation = {**exact, "page_size": 2, "cursor": first["cursor"]}
    corrupted = {**continuation, "cursor": ("1" if first["cursor"][0] == "0" else "0") + first["cursor"][1:]}
    post(2, ROUTE, corrupted, error="snapshot unavailable")
    post(2, ROUTE, {**continuation, "depth": 1}, error="snapshot unavailable")
    post(1, ROUTE, continuation, error="node not found")
    renewed = post(2, f"/tasks/{TASK}/heartbeat", {
        "token": claim["token"], "lease_seconds": 180,
    })
    assert renewed["expires_at"] > claim["expires_at"]
    publish(PROJECT_SPEC, "linked-rules", [
        f"<urn:fixture:a> <{RELATION}> <urn:fixture:new> .",
        f"<urn:fixture:b> <{RELATION}> <urn:fixture:new> .",
        '<urn:fixture:new> <urn:fixture:title> "new" .',
    ])
    assert entities(intake(**exact))[-1] == "urn:fixture:new"
    last = intake(**continuation)
    assert entities(last) == EXPECTED[2:] and last["sha256"] == complete["sha256"]
    post(1, "/grants/fixture-project/revoke", {})
    post(2, ROUTE, continuation, error="snapshot unavailable")
    assert entities(intake(**exact)) == EXPECTED[:3]

    stage_root = "urn:fixture:staged-root"
    staged = directory / "revision.ttl"

    def stage(expected, leaf):
        staged.write_text(
            f'<{stage_root}> <{RELATION}> <{leaf}> .\n'
            f'<{leaf}> <urn:fixture:title> "staged" .\n'
        )
        command(1, "import", "turtle", REPOSITORY, "staged-moving", str(staged),
                "--expected-version", str(expected), "--policy", "trust_import")

    stage(0, "urn:fixture:staged-v1")
    staged_query = {**exact, "root": stage_root, "depth": 1, "page_size": 1}
    staged_first = intake(**staged_query)
    assert entities(staged_first) == [stage_root] and staged_first["cursor"]
    stage(1, "urn:fixture:staged-v2")
    assert entities(intake(**staged_query, cursor=staged_first["cursor"])) == ["urn:fixture:staged-v1"]
    assert entities(intake(**{**staged_query, "page_size": 16}))[-1] == "urn:fixture:staged-v2"

    fanout = "urn:fixture:fanout"
    publish(REPOSITORY, "fanout", [
        statement for index in range(120) for statement in (
            f"<{fanout}> <{RELATION}> <urn:fixture:term:{index:03}> .",
            f'<urn:fixture:term:{index:03}> <urn:fixture:title> "{index}" .',
        )
    ])
    first = intake(**{**exact, "root": fanout, "depth": 1}, page_size=16)
    assert len(first["entities"]) == 16 and first["cursor"]
    assert first["sha256"] is None
    verify_no_external_fetch(publish, intake, exact)
    return {"sha256": complete["sha256"], "entities": len(complete["entities"]),
            "fanout": 120, "page_size": 16, "staged_replacement_pinned": True,
            "external_requests": 0,
            "p50_ms": round(median(times), 2)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--worker-config", type=Path, required=True)
    parser.add_argument("--legacy-native", type=Path)
    parser.add_argument("--legacy-worker-config", type=Path)
    parser.add_argument("--schema", type=int, default=60)
    args = parser.parse_args()
    cli = args.cli.resolve()
    os.environ["CLOUDFLARE_CF_FETCH_ENABLED"] = "false"
    with tempfile.TemporaryDirectory(prefix="tixology-rdf-linked-") as temporary:
        directory = Path(temporary)
        os.environ["CLOUDFLARE_DEV_REGISTRY_PATH"] = str(directory / "registry")
        hashes = []
        for name, host, legacy in (
            ("sqlite", partial(native, executable=args.native.resolve()),
             partial(native, executable=args.legacy_native.resolve()) if args.legacy_native else None),
            ("workerd", partial(worker, config=args.worker_config.resolve()),
             partial(worker, config=args.legacy_worker_config.resolve()) if args.legacy_worker_config else None),
        ):
            fixture_dir, state = directory / f"{name}-cli", directory / f"{name}-db"
            fixture_dir.mkdir()
            with host(state) as origin:
                result = exercise(cli, origin, fixture_dir)
            check_schema(state, args.schema)
            if legacy:
                with legacy(directory / f"{name}-legacy-db") as origin:
                    check_legacy(cli, origin, fixture_dir)
            hashes.append(result["sha256"])
            print(json.dumps({"host": name, "schema": args.schema, "legacy_fallback": legacy is not None,
                              **result}), flush=True)
        assert len(set(hashes)) == 1


if __name__ == "__main__":
    main()
