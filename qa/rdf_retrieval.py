"""Check signed scoped retrieval on native SQLite and local workerd."""

import argparse
from functools import partial
import json
import os
from pathlib import Path
from statistics import median
import tempfile
from time import monotonic

from rdflib import Literal, URIRef
from rdflib.namespace import PROV

from geas_fixture import GEAS, PIN_PATH, build, read_graph, verify_pin
from rdf_neighborhood import DESTINATION, commands
from run import native, worker

DECISION = "urn:company:decision"
STATUS = "urn:company:status"
CITES = "urn:company:cites"
LABEL = "urn:company:label"


def company(command, post, publish):
    public = [
        f'<{DECISION}> <{STATUS}> "Approved" .',
        f'<{DECISION}> <{CITES}> <urn:engineering:memo> .',
        f'<urn:engineering:memo> <{LABEL}> "Engineering approval memo" .',
        f'<urn:engineering:memo> <{CITES}> <{DECISION}> .',
    ]
    publish("engineering", public)
    find = ("rdf-find", "APPROVAL MEMO")
    outgoing = ("rdf-follow", DECISION, "--predicate", CITES)
    incoming = (*outgoing, "--direction", "incoming")
    explain = ("rdf-explain", DECISION, STATUS, '"Approved"', "--citation-predicate", CITES)
    queries = (find, outgoing, incoming, explain)
    baseline = [command(2, *query) for query in queries]
    assert baseline[0]["items"][0]["iri"] == "urn:engineering:memo"
    assert baseline[1]["items"][0]["object"] == "<urn:engineering:memo>"
    assert baseline[2]["items"][0]["subject"] == "<urn:engineering:memo>"
    assert [row["kind"] for row in baseline[3]["items"]] == ["assertion", "citation"]
    assert {row["source"] for row in baseline[3]["items"]} == {"engineering"}
    assert {row["version"] for row in baseline[3]["items"]} == {1}

    first = command(2, *explain, "--page-size", "1")
    continuation = (*explain, "--page-size", "1", "--cursor", first["cursor"])
    last = command(2, *continuation)
    assert first["items"] + last["items"] == baseline[3]["items"]
    assert last["cursor"] is None

    hidden = {
        "destination": "/spec/legal/",
        "source": "legal",
        "format": "turtle",
        "policy": "trust_import",
    }
    post(1, "/imports", {
        **hidden, "content": "\n".join(line.replace("engineering", "legal")
                                       .replace("Engineering", "Legal") for line in public),
    })
    for phase in ("added", "removed"):
        assert [command(2, *query) for query in queries] == baseline, phase
        assert command(2, *continuation) == last, phase
        if phase == "added":
            post(1, "/imports", {**hidden, "content": ""})

    publish("engineering-copy", public)
    duplicate = command(2, *explain)
    assert [row["source"] for row in duplicate["items"]] == [
        "engineering", "engineering-copy", "engineering", "engineering-copy",
    ]
    publish("high-degree", [
        f"<urn:company:hub> <{CITES}> <urn:company:link:{index:03}> ."
        for index in range(257)
    ])
    page = command(2, "rdf-follow", "urn:company:hub", "--page-size", "64")
    assert len(page["items"]) == 64 and page["truncated"] and page["cursor"]
    first = command(2, *explain, "--page-size", "1")
    publish("engineering", public[:-2])
    command(2, *explain, "--page-size", "1", "--cursor", first["cursor"],
            error="snapshot unavailable")
    return baseline


def geas(command, publish, fixture):
    publish("fluoridation", fixture.turtle.decode().splitlines())
    pin = json.loads(PIN_PATH.read_text())
    graph = read_graph(fixture.turtle)
    results = []
    for claim, stance in sorted({(item["claim"], item["stance"]) for item in pin["evidence"]}):
        found = command(2, "rdf-find", claim)
        assert [(row["iri"], row["source"], row["version"]) for row in found["items"]] == [
            (claim, "fluoridation", 1),
        ]
        followed = command(2, "rdf-follow", claim, "--predicate", str(GEAS.supportedBy))
        explained = command(2, "rdf-explain", claim, str(GEAS.stance), Literal(stance).n3(),
                            "--citation-predicate", str(GEAS.supportedBy))
        anchors = {item["evidence"]: item for item in pin["evidence"] if item["claim"] == claim}
        assert {row["object"].strip("<>") for row in followed["items"]} == anchors.keys()
        assert {row["object"].strip("<>") for row in explained["items"] if row["kind"] == "citation"} == anchors.keys()
        assert {row["version"] for row in explained["items"]} == {1}
        for anchor, evidence in anchors.items():
            links = command(2, "rdf-follow", anchor, "--predicate", str(PROV.wasDerivedFrom))
            source = links["items"][0]["object"].strip("<>")
            source_rows = command(2, "rdf-follow", source, "--predicate", str(GEAS.sha256))
            assert source_rows["items"][0]["object"] == Literal(evidence["source_sha256"]).n3()
            quote = command(2, "rdf-follow", anchor, "--predicate", str(GEAS.exactQuote))
            start, end = evidence["characters"]
            passage = (fixture.checkout / evidence["path"]).read_text()[start:end]
            assert quote["items"][0]["object"] == Literal(passage).n3()
        results.append(explained)

    retracted = next(item for item in pin["evidence"] if item["stance"] == "questions")
    claim = retracted["claim"]
    graph.remove((URIRef(claim), GEAS.stance, Literal("questions")))
    publish("fluoridation", graph.serialize(format="turtle").splitlines())
    assert command(2, "rdf-explain", claim, str(GEAS.stance), '"questions"')["items"] == []
    followed = command(2, "rdf-follow", claim, "--predicate", str(GEAS.supportedBy))
    assert {row["version"] for row in followed["items"]} == {2}
    assert all(row["version"] == 1 for result in results for row in result["items"])
    return results


def exercise(cli, host, directory, fixture):
    directory.mkdir()
    with host(directory / "host") as origin:
        command, post, publish = commands(cli, origin, directory)
        command(1, "bootstrap")
        post(1, "/grants", {
            "id": "engineering-read", "parent_id": "root-spec", "branch": DESTINATION,
            "recipient": command(2, "pubkey", text=True), "actions": ["read"], "delegable": False,
        })
        results = (company(command, post, publish), geas(command, publish, fixture))
        elapsed = []
        for _ in range(20):
            start = monotonic()
            command(2, "rdf-find", "approval memo")
            elapsed.append((monotonic() - start) * 1000)
        first = command(2, "rdf-explain", DECISION, STATUS, '"Approved"', "--page-size", "1")
        post(1, "/grants/engineering-read/revoke", {})
        command(2, "rdf-explain", DECISION, STATUS, '"Approved"', "--page-size", "1",
                "--cursor", first["cursor"], error="snapshot unavailable")
        print(json.dumps({"host": directory.name, "find_cli_ms_p50": round(median(elapsed), 2),
                          "find_cli_ms_p95": round(sorted(elapsed)[18], 2), "samples": len(elapsed)}),
              flush=True)
        return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("geas_checkout", type=Path)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    args = parser.parse_args()
    os.environ["CLOUDFLARE_CF_FETCH_ENABLED"] = "false"
    with tempfile.TemporaryDirectory(prefix="tix-rdf-retrieval-") as temp:
        directory = Path(temp).resolve()
        os.environ["CLOUDFLARE_DEV_REGISTRY_PATH"] = str(directory / "registry")
        fixture = build(args.geas_checkout, directory)
        verify_pin(fixture)
        cli = args.cli.resolve()
        native_result = exercise(
            cli, partial(native, executable=args.native), directory / "sqlite", fixture,
        )
        worker_result = exercise(
            cli, partial(worker, config=args.worker_config), directory / "workerd", fixture,
        )
        assert native_result == worker_result


if __name__ == "__main__":
    main()
