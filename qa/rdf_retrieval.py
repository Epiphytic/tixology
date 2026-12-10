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
from rdflib.compare import isomorphic
from rdflib.namespace import PROV

from geas_fixture import GEAS, PIN_PATH, build, read_graph, verify_pin
from rdf_neighborhood import DESTINATION, PROJECT, commands
from run import native, worker

DECISION = "urn:company:decision"
STATUS = "urn:company:status"
CITES = "urn:company:cites"
LABEL = "urn:company:label"
COMPANY = Path(__file__).with_name("fixtures") / "rdf-retrieval"


def company(command, post, publish, stage):
    public = (COMPANY / "engineering.ttl").read_text()
    publish("engineering", public.splitlines())
    publish("engineering-memo", (COMPANY / "engineering-memo.ttl").read_text().splitlines())
    post(1, "/nodes", {"id": "release", "title": "Release", "path": "/task/release/"})
    references = "/nodes/release/external-references"
    post(1, references, {"expectedVersion": 1, "reference": {
        "relation": "references", "label": "Release decision", "target": DECISION,
    }})
    post(1, "/nodes", {"id": "private-memo", "title": "Legal memo", "path": "/spec/legal/memo/"})
    private_memo = f"urn:tixology:node:{PROJECT}:private-memo"
    publish("partitioned", [f"<{DECISION}> <{CITES}> <{private_memo}> ."])
    start = command(2, "request", "GET", references)["externalReferences"][0]["target"]
    assert start == DECISION
    find = ("rdf-find", "APPROVAL MEMO")
    outgoing = ("rdf-follow", start, "--predicate", CITES)
    incoming = (*outgoing, "--direction", "incoming")
    explain = ("rdf-explain", start, STATUS, '"Approved"', "--citation-predicate", CITES)
    queries = (find, outgoing, incoming, explain, ("rdf-find", "release decision"))
    baseline = [command(2, *query) for query in queries]
    assert baseline[0]["items"][0]["iri"] == "urn:engineering:memo"
    assert baseline[1]["items"][0]["object"] == "<urn:engineering:memo>"
    assert len(baseline[1]["items"]) == 1
    assert [row["target"] for row in command(1, *outgoing)["items"]] == [
        "urn:engineering:memo", private_memo,
    ]
    assert command(2, "rdf-find", private_memo)["items"] == []
    assert command(2, "rdf-follow", private_memo, "--direction", "incoming")["items"] == []
    assert baseline[2]["items"][0]["subject"] == "<urn:engineering:memo>"
    assert baseline[2]["items"][0]["target"] == "urn:engineering:memo"
    assert [row["kind"] for row in baseline[3]["items"]] == ["assertion", "citation"]
    assert {row["source"] for row in baseline[3]["items"]} == {"engineering"}
    assert {row["version"] for row in baseline[3]["items"]} == {1}
    assert baseline[4]["items"][0]["iri"] == start
    memo = ("rdf-follow", baseline[3]["items"][1]["target"], "--predicate", LABEL)
    assert baseline[1]["items"][0]["target"] == memo[1]
    queries += (memo,)
    baseline.append(command(2, *memo))
    assert [(row["source"], row["object"], row["target"]) for row in baseline[-1]["items"]] == [
        ("engineering-memo", '"Engineering approval memo"', None),
    ]

    first = command(2, *explain, "--page-size", "1")
    continuation = (*explain, "--page-size", "1", "--cursor", first["cursor"])
    last = command(2, *continuation)
    assert first["items"] + last["items"] == baseline[3]["items"]
    assert last["cursor"] is None
    command(1, *continuation, error="snapshot unavailable")
    command(2, *continuation[:-1], "0" * 64, error="snapshot unavailable")

    hidden = {
        "destination": "/spec/legal/",
        "source": "legal",
        "format": "turtle",
        "policy": "trust_import",
    }
    post(1, "/imports", {
        **hidden, "content": (COMPANY / "legal.ttl").read_text(),
    })
    for phase in ("added", "removed"):
        assert [command(2, *query) for query in queries] == baseline, phase
        assert command(2, *continuation) == last, phase
        if phase == "added":
            post(1, "/imports", {**hidden, "content": ""})

    publish("engineering-copy", public.splitlines())
    duplicate = command(2, *explain)
    assert [row["source"] for row in duplicate["items"]] == [
        "engineering", "engineering-copy", "engineering", "engineering-copy",
    ]
    stage("high-degree", "\n".join(
        f"<urn:company:hub> <{CITES}> <urn:company:link:{index:03}> ."
        for index in range(257)
    ), 0)
    follow_hub = ("rdf-follow", "urn:company:hub", "--page-size", "64")
    page = command(2, *follow_hub)
    targets = []
    while True:
        assert len(page["items"]) == 64 and page["truncated"] and page["complete"]
        targets.extend(row["target"] for row in page["items"])
        if page["cursor"] is None:
            break
        next_page = (*follow_hub, "--cursor", page["cursor"])
        page = command(2, *next_page)
        assert command(2, *next_page) == page
    assert targets == [f"urn:company:link:{index:03}" for index in range(256)]
    first = command(2, *explain, "--page-size", "1")
    publish("engineering", [f'<{DECISION}> <{STATUS}> "Approved" .'])
    command(2, *explain, "--page-size", "1", "--cursor", first["cursor"],
            error="snapshot unavailable")
    return baseline


def geas(command, post, stage, fixture):
    stage("fluoridation", fixture.turtle.decode(), 0)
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
            source = links["items"][0]["target"]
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
    stage("fluoridation", graph.serialize(format="turtle"), 1)
    assert command(2, "rdf-explain", claim, str(GEAS.stance), '"questions"')["items"] == []
    followed = command(2, "rdf-follow", claim, "--predicate", str(GEAS.supportedBy))
    assert {row["version"] for row in followed["items"]} == {2}
    assertion = next(result["items"][0] for result in results
                     if result["items"][0]["subject"] == f"<{claim}>")
    audit = {field: assertion[field] for field in ("destination", "source", "version")}
    parts = []
    part = 0
    while part is not None:
        response = post(2, "/imports/rdf-stage/read", {**audit, "part": part})
        assert all(response[field] == value for field, value in audit.items())
        parts.append(response["turtle"])
        part = response["next_part"]
    assert isomorphic(read_graph("".join(parts)), read_graph(fixture.turtle))
    return results


def exercise(cli, host, directory, fixture):
    directory.mkdir()
    with host(directory / "host") as origin:
        command, post, publish = commands(cli, origin, directory)
        def stage(source, turtle, expected):
            file = directory / f"{source}.ttl"
            file.write_text(turtle)
            receipt = command(1, "import", "turtle", DESTINATION, source, str(file),
                              "--expected-version", str(expected), "--policy", "trust_import")
            assert receipt == {"created": int(expected == 0), "updated": int(expected != 0), "skipped": 0}
            assert post(1, "/imports/rdf-stage/version", {
                "destination": DESTINATION, "source": source,
            })["version"] == expected + 1

        command(1, "bootstrap")
        reader = command(2, "pubkey", text=True)
        post(1, "/grants", {
            "id": "engineering-read", "parent_id": "root-spec", "branch": DESTINATION,
            "recipient": reader, "actions": ["read"], "delegable": False,
        })
        post(1, "/grants", {
            "id": "release-read", "parent_id": "root-task", "branch": "/task/release/",
            "recipient": reader, "actions": ["read"], "delegable": False,
        })
        results = (company(command, post, publish, stage), geas(command, post, stage, fixture))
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
