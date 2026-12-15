"""Verify signed previous-work retrieval on SQLite and local workerd."""

import argparse
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from run import ROOT, native, suite_worker
from signing import OPERATOR, build_signer
from slot2_exact_claim import BUILDER, signed

PROJECT = "/projects/ak11-previous-work"
PREFIXES = """
@prefix tx: <urn:tixology:repo:> .
@prefix code: <https://tixology.dev/ontology/code/> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
"""
REV = "a" * 40
OLD = "b" * 40
GITHUB = "https://github.com/example/project"
FILE = "crates/domain/src/output.rs"
OLD_FILE = "src/render.rs"
ALIAS = "legacy/output.rs"
SYMBOL = "output::render"


def exercise(origin, signer, profile):
    def call(method, route, body=None, *, actor=1, expect=200):
        return signed(origin, signer, method, PROJECT + route, body, actor=actor, expect=expect)

    def find(kind, value, *, file=None, actor=2, expect=200, **options):
        selector = {"kind": kind, "value": value}
        if file is not None:
            selector["file"] = file
        return call("POST", "/search", {"mode": "previous_work", "selector": selector, **options},
                    actor=actor, expect=expect)

    def grant(id, tree, branch):
        call("POST", "/grants", {"id": id, "parent_id": f"root-{tree}", "branch": branch,
                                 "recipient": BUILDER, "actions": ["read"]}, expect=201)

    def publish(source, content, destination="/spec/public/"):
        return call("POST", "/imports", {"destination": destination, "source": source,
                                         "format": "turtle", "content": PREFIXES + content})

    def ids(response):
        return [item["id"] for item in response["items"]]

    call("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    for id, path in (("public", "/task/public/ticket/"), ("private", "/task/private/ticket/")):
        call("POST", "/nodes", {"id": id, "path": path, "title": id}, expect=201)
    call("POST", "/phases", {"id": "delivery", "path": "/task/public/"}, expect=201)
    call("POST", "/phases/delivery/accept", {"tasks": ["public"]})
    grant("public-spec", "spec", "/spec/public/")
    grant("public-history", "history", "/history/public/")
    grant("public-task", "task", "/task/public/")

    publish("implementation", f"""
      tx:renderer a tx:Capability ; tx:partOf tx:output ;
        tx:implementedBy <{GITHUB}/blob/{REV}/{FILE}#L11-L14>,
          <{GITHUB}/blob/main/{FILE}#L80>, <{GITHUB}/blob/{OLD}/{OLD_FILE}#L7> ;
        code:implementedBySymbol code:fixture-render ;
        rdfs:label "Render output" .
      tx:output a tx:Capability ; tx:component "output" .
      tx:current-file code:physicalPath "{FILE}" ; tx:renamedFrom tx:old-file, tx:alias-file .
      tx:old-file code:physicalPath "{OLD_FILE}" .
      tx:alias-file code:physicalPath "{ALIAS}" .
      code:fixture-render a code:Symbol ; code:label "{SYMBOL}" ;
        code:physicalMemberOf tx:current-file, tx:old-file .
    """)
    publish("history", f"""
      tx:decision a tx:Decision ; tx:affects tx:output ; tx:recordedIn tx:pr ;
        tx:component "delivery-emitter" ;
        tx:evidence <{GITHUB}/commit/{REV}> ;
        rdfs:label "Record decision" .
      tx:attempt a tx:Attempt ; tx:affects tx:renderer ; tx:recordedIn tx:pr ;
        tx:errorSignature "bad output: E023" ; tx:workItem "public" ;
        tx:phase "delivery" ; rdfs:label "First attempt" .
      tx:fix a tx:Fix ; tx:affects tx:renderer ; tx:supersedes tx:attempt ;
        tx:recordedIn tx:pr ; rdfs:label "Repair output" .
      tx:pr a tx:PullRequest ; tx:url <{GITHUB}/pull/17> ; tx:state "MERGED" .
    """, "/history/public/")
    call("POST", "/memory/finding", {"body": "Observed the earlier output bug.",
         "confidence": "verification", "evidence": ["fixture:check"],
         "scope": {"files": [OLD_FILE], "tickets": ["public"], "versions": ["1.0"]}}, expect=201)
    for id, scope in (
        ("direct-file", {"files": [FILE, ALIAS]}),
        ("related-file", {"files": [ALIAS]}),
        ("related-component", {"components": ["delivery-emitter"]}),
        ("direct-phase", {"phases": ["delivery"]}),
    ):
        call("POST", f"/memory/{id}", {"body": "Earlier output knowledge.",
             "confidence": "observation", "scope": {"tickets": ["public"], **scope}}, expect=201)
    call("POST", "/memory/restricted", {"body": "Private attempt.",
         "confidence": "observation", "scope": {"files": [FILE], "tickets": ["public", "private"]}},
         expect=201)
    call("POST", "/history", {"id": "ticket-decision", "path": "/history/public/ticket-decision/",
                              "kind": "adr", "title": "Ticket decision", "commit": REV,
                              "affected": ["public"]}, expect=201)
    call("POST", "/tasks/public/comment", {"comment": "Attempted a previous repair."})

    for file in (None, FILE, OLD_FILE):
        symbol = find("symbol", SYMBOL, file=file)
        assert symbol["resolution"] == "matched" and "urn:tixology:repo:renderer" in ids(symbol), symbol

    result = find("file", FILE)
    assert "urn:tixology:repo:renderer" in ids(result), result
    assert {"decision", "attempt", "fix", "pr"} <= {
        id.removeprefix("urn:tixology:repo:") for id in ids(result)
    }, result
    assert ids(result).count("urn:tixology:repo:renderer") == 1
    assert "restricted" not in ids(result) and "finding" in ids(result), result
    assert result == find("file", FILE), result
    assert "urn:tixology:repo:pr" not in ids(find("file", FILE, depth=1))
    assert find("file", FILE, limit=2)["items"] == result["items"][:2]
    renderer = next(item for item in result["items"] if item["id"] == "urn:tixology:repo:renderer")
    links = {link["url"]: link for link in renderer["evidence"]}
    assert links[f"{GITHUB}/blob/{REV}/{FILE}#L11-L14"]["revision"] == REV
    assert links[f"{GITHUB}/blob/{OLD}/{OLD_FILE}#L7"]["file"] == OLD_FILE
    assert f"{GITHUB}/blob/main/{FILE}#L80" not in links
    assert any(link.get("start_line") == 11 and link.get("end_line") == 14 for link in links.values())
    finding = next(item for item in result["items"] if item["id"] == "finding")
    assert finding["applicability"]["versions"] == ["1.0"], finding
    distances = {item["id"]: item["distance"] for item in result["items"] if item["kind"] == "memory"}
    assert distances == {"direct-file": 0, "finding": 1, "related-file": 1, "related-component": 2}, distances
    assert "related-component" not in ids(find("file", FILE, depth=1))
    assert "related-file" not in ids(find("file", FILE, depth=0))
    assert "finding" not in ids(find("file", FILE, depth=0))
    assert {"public", "ticket-decision"} <= set(ids(find("ticket", "public")))
    assert any(item["kind"] == "comment" for item in find("ticket", "public")["items"])
    assert not ids(find("ticket", "private"))
    assert not ids(find("phase", "absent"))
    phase = find("phase", "delivery")
    assert {"delivery", "public", "ticket-decision", "urn:tixology:repo:attempt"} <= set(ids(phase))
    phase_distances = {item["id"]: item["distance"] for item in phase["items"] if item["kind"] == "memory"}
    assert phase_distances == {
        "direct-phase": 0, "direct-file": 1, "finding": 1, "related-file": 1, "related-component": 1,
    }, phase_distances
    assert {item["id"] for item in find("phase", "delivery", depth=0)["items"]} == {
        "delivery", "direct-phase", "urn:tixology:repo:attempt",
    }
    assert not ids(find("phase", "delivery", actor=3))
    assert "urn:tixology:repo:attempt" in ids(find("error_signature", "bad output: E023"))
    assert not ids(find("error_signature", "bad output"))
    assert "urn:tixology:repo:decision" in ids(find("component", "output"))
    assert "urn:tixology:repo:renderer" in ids(find("capability", "urn:tixology:repo:renderer"))
    assert "urn:tixology:repo:renderer" in ids(find("file", OLD_FILE))
    assert "urn:tixology:repo:renderer" in ids(find("symbol", SYMBOL))
    assert not ids(find("symbol", SYMBOL, file="src/missing.rs"))
    assert not ids(find("file", FILE, actor=3))
    find("file", "../output.rs", expect=400)
    find("file", FILE, depth=5, expect=400)
    find("file", FILE, limit=0, expect=400)

    publish("hidden", f"""
      tx:hidden a tx:Decision ; tx:affects tx:output ;
        tx:evidence <{GITHUB}/blob/{REV}/{FILE}#L98> .
      tx:restrictedEndpoint a tx:Decision ; tx:affects tx:output ;
        tx:recordedIn <urn:tixology:node:ak11-previous-work:private> .
    """, "/history/private/")
    publish("hidden-link", """
      tx:renderer tx:includes <urn:tixology:node:ak11-previous-work:private> .
    """)
    assert find("file", FILE) == result
    call("POST", "/grants/public-history/revoke")
    assert "urn:tixology:repo:decision" not in ids(find("file", FILE))
    grant("public-history-again", "history", "/history/public/")
    assert find("file", FILE) == result

    call("POST", "/memory/alias-symbol", {
        "body": "A memory attached to the old symbol file.", "confidence": "observation",
        "scope": {"tickets": ["public"], "symbols": [{"file": OLD_FILE, "name": SYMBOL}]},
    }, expect=201)
    alias_memory = next(item for item in find("symbol", SYMBOL, file=FILE)["items"]
                        if item["id"] == "alias-symbol")
    assert alias_memory["distance"] == 0, alias_memory

    publish("ambiguous", f"""
      code:fixture-other a code:Symbol ; code:label "{SYMBOL}" ;
        code:physicalMemberOf tx:other-file .
      tx:other-file code:physicalPath "src/other.rs" .
    """)
    ambiguous = find("symbol", SYMBOL)
    assert ambiguous["resolution"] == "ambiguous" and not ids(ambiguous), ambiguous
    assert ambiguous["candidates"] == [
        {"iri": "https://tixology.dev/ontology/code/fixture-other", "files": ["src/other.rs"]},
        {"iri": "https://tixology.dev/ontology/code/fixture-render", "files": [FILE, OLD_FILE]},
    ], ambiguous
    for file in (FILE, OLD_FILE):
        assert "urn:tixology:repo:renderer" in ids(find("symbol", SYMBOL, file=file))

    def fanout(name, size, destination="/history/public/"):
        publish(name, "\n".join(
            f"tx:{name}-{i:03} a tx:Decision ; tx:affects tx:{name} ."
            for i in range(size)
        ), destination)
        binding = {"destination": destination, "source": name, "version": 1}
        for _ in range(2 + 2 * size // 12):
            index = call("POST", "/imports/rdf-neighborhood/backfill", binding)
            if index["state"] == "ready":
                break
            assert index["state"] == "pending", index
        else:
            raise AssertionError(f"RDF index is still pending for {name}")

    # Hidden fan-out must not consume the visible traversal budget.
    fanout("renderer", 300, "/history/private/")
    assert find("file", FILE) == result
    fanout("wide", 120)
    wide = find("capability", "urn:tixology:repo:wide", limit=100)
    assert len(wide["items"]) == 100 and wide["truncated"], wide
    assert wide == find("capability", "urn:tixology:repo:wide", limit=100)
    fanout("limit", 300)
    assert "limit" in find("capability", "urn:tixology:repo:limit", expect=429)["error"]
    assert find("file", FILE) == result

    if profile:
        for depth in (1, 4):
            samples = []
            for _ in range(profile):
                before = perf_counter()
                assert find("capability", "urn:tixology:repo:wide", limit=100, depth=depth) == wide
                samples.append((perf_counter() - before) * 1000)
            print(f"previous_work branches=120 depth={depth} limit=100 "
                  f"requests={profile} median_ms={median(samples):.2f} max_ms={max(samples):.2f}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("native", "workerd"), required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    parser.add_argument("--profile", type=int, default=0)
    args = parser.parse_args()
    open_worker = suite_worker()
    host = (lambda state: native(state, executable=args.native)) if args.host == "native" else (
        lambda state: open_worker(state, config=args.worker_config)
    )
    with TemporaryDirectory(prefix="ak11-state-", dir=ROOT) as directory:
        with host(Path(directory)) as origin:
            exercise(origin, args.signer or build_signer(), args.profile)


if __name__ == "__main__":
    main()
