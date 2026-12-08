"""Build and verify the pinned public Geas topic in a disposable workspace."""

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from urllib.parse import unquote

from rdflib import Graph, Literal, Namespace, RDF, URIRef
from rdflib.namespace import PROV


REVISION = "9490a901db509fc30ed88967391826c2a1d2f877"
REPOSITORY = "https://github.com/Epiphytic/geas"
PACK = Path("tests/fixtures/fluoridation_knowledge.yaml")
CORPUS = PACK.with_name("fluoridation_corpus")
TOPIC = "concept:community-water-fluoridation"
INSTANT = "2026-08-02T12:00:00+00:00"
ACTOR = "operator:tixology-phase-0"
GEAS = Namespace("urn:geas:vocab:")
CARIES = URIRef("urn:geas:concept:concept%3Afluoridation-caries-effects")
POSITIONS = {"organization:cdc": ("asserts", 1), "organization:cochrane": ("questions", 2)}
PIN_PATH = Path(__file__).with_name("fixtures") / "geas-fluoridation.json"
SOURCE_FILES = ("01_cdc.md", "02_cochrane.md", "03_ntp.md", "04_epa.md", "99_poisoned_marketing.md")


def sha256(content):
    return hashlib.sha256(content).hexdigest()


def json_bytes(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


@dataclass(frozen=True)
class Fixture:
    checkout: Path
    turtle: bytes
    snapshot: str
    snapshot_digest: str
    source_files: dict
    evidence_records: dict


def seed(checkout, store_root):
    # Use Geas's canonical ingest APIs for an explicit clock. The corresponding
    # source-add and knowledge-import CLI commands use the current time.
    from research_agent.knowledge import KnowledgeImporter, KnowledgePack
    from research_agent.store import ImmutableStore

    store = ImmutableStore(store_root)
    store.initialize()
    instant = datetime.fromisoformat(INSTANT)
    sources = {}
    for name in SOURCE_FILES:
        path = CORPUS / name
        uri = f"{REPOSITORY}/blob/{REVISION}/{path.as_posix()}"
        content = (checkout / path).read_bytes()
        source = store.ingest_bytes(content, source_uri=uri, media_type="text/markdown",
                                    connector_id="connector:local-file", license="Apache-2.0",
                                    acquired_at=instant)
        sources[source.id] = path.as_posix()
    KnowledgeImporter(store=store, clock=lambda: instant).import_pack(
        KnowledgePack.from_yaml(checkout / PACK), imported_by=ACTOR
    )
    records = {record["id"]: record for record in store.iter_records("evidence-fragment")}
    for source in store.iter_records("source-version"):
        if store.read_blob(source["content_sha256"]) != (checkout / sources[source["id"]]).read_bytes():
            raise ValueError(f"store blob differs from the pinned corpus for {source['id']}")
    return {"sources": sources, "evidence": records}


def build(upstream, directory):
    directory = directory.resolve()
    checkout = directory / "geas"
    isolated = directory / "home"
    isolated.mkdir()
    env = {name: os.environ[name] for name in ("PATH", "TMPDIR", "PYTHONPATH") if name in os.environ}
    env.update(HOME=str(isolated), XDG_CONFIG_HOME=str(isolated / "config"),
               XDG_STATE_HOME=str(isolated / "state"), XDG_CACHE_HOME=str(isolated / "cache"),
               GIT_CONFIG_NOSYSTEM="1", PYTHONDONTWRITEBYTECODE="1")

    def run(argv, cwd=directory):
        return subprocess.check_output(argv, cwd=cwd, env=env)

    git = ["git", "-c", "core.hooksPath=/dev/null"]
    run([*git, "clone", "--quiet", "--no-local", "--no-checkout", str(upstream.resolve()), str(checkout)])
    run([*git, "checkout", "--quiet", "--detach", REVISION], checkout)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(checkout / "src"), env.get("PYTHONPATH")]))
    store = directory / "store"
    database = directory / "projection.sqlite"
    output = directory / "fluoridation.ttl"
    inputs = json.loads(run([sys.executable, str(Path(__file__).resolve()), "seed", str(checkout), str(store)], checkout))

    def geas(*args):
        # Invoke the wheel's geas console entry point with the pinned checkout
        # first on the child's module path and a blank home for configuration.
        return json.loads(run([sys.executable, "-c", "from research_agent.cli import main; main()", *args], checkout))

    snapshot = geas("truth-snapshot", "--root", str(store), "--workspace", str(checkout),
                    "--created-by", ACTOR, "--created-at", INSTANT)
    geas("projection-build", snapshot["record_path"], str(database), "--root", str(store),
         "--workspace", str(checkout))
    receipt = geas("topic-export", TOPIC, str(output), "--database", str(database),
                   "--as-of", INSTANT, "--format", "turtle")
    export = output.read_bytes()
    if receipt["snapshot_id"] != snapshot["snapshot"]["id"] or receipt["bytes"] != len(export):
        raise ValueError("Geas export does not identify its input snapshot and byte length")
    return Fixture(checkout, export, receipt["snapshot_id"], snapshot["record_digest"],
                   inputs["sources"], inputs["evidence"])


def read_graph(content):
    return Graph().parse(data=content, format="turtle")


def one(graph, subject, predicate, label):
    values = list(graph.objects(subject, predicate))
    if len(values) != 1:
        raise ValueError(f"expected one {label} for {subject}")
    return values[0]


def verify_evidence(graph, fixture):
    results = []
    for attribution, (stance, count) in POSITIONS.items():
        claims = set(graph.subjects(GEAS.about, CARIES)) & set(graph.subjects(GEAS.assertedBy, Literal(attribution)))
        if len(claims) != 1:
            raise ValueError(f"expected one competing claim from {attribution}")
        claim = claims.pop()
        if one(graph, claim, GEAS.stance, "stance") != Literal(stance):
            raise ValueError(f"incorrect stance for {claim}")
        anchors = list(graph.objects(claim, GEAS.supportedBy))
        if len(anchors) != count:
            raise ValueError(f"incorrect evidence count for {claim}")
        for anchor in anchors:
            source = one(graph, anchor, PROV.wasDerivedFrom, "source version link")
            version = unquote(str(source).removeprefix("urn:geas:source:"))
            relative = fixture.source_files.get(version)
            if relative is None or (source, RDF.type, GEAS.Source) not in graph:
                raise ValueError(f"unknown source version for {anchor}")
            locator = f"{REPOSITORY}/blob/{REVISION}/{relative}"
            if any(one(graph, subject, GEAS.sourceLocator, "source locator") != Literal(locator)
                   for subject in (anchor, source)):
                raise ValueError(f"source locator does not identify the pinned version for {anchor}")
            content = (fixture.checkout / relative).read_bytes()
            digest = sha256(content)
            if one(graph, source, GEAS.sha256, "source digest") != Literal(digest):
                raise ValueError(f"source digest mismatch for {anchor}")
            exact = str(one(graph, anchor, GEAS.exactQuote, "exact quote selector"))
            text = content.decode("utf-8")
            start = text.find(exact)
            selector = {"type": "text_quote", "exact": exact}
            if (one(graph, anchor, GEAS.selectorType, "selector type") != Literal("text_quote")
                    or not exact or start == -1 or text.find(exact, start + 1) != -1):
                raise ValueError(f"selector does not resolve uniquely for {anchor}")
            # This pack uses standalone quote selectors. Detect new fields so
            # they cannot silently be discarded from a future fixture update.
            optional = (GEAS.selectorPrefix, GEAS.selectorSuffix, GEAS.rangeStart,
                        GEAS.rangeEnd, GEAS.selectorPointer)
            if any((anchor, predicate, None) in graph for predicate in optional):
                raise ValueError(f"unexpected selector fields for {anchor}")
            record_id = unquote(str(anchor).removeprefix("urn:geas:evidence:"))
            record = fixture.evidence_records.get(record_id)
            exact_sha256 = sha256(exact.encode())
            if (record is None or record["source_version"] != version
                    or record["content_sha256"] != exact_sha256
                    or {k: v for k, v in record["selector"].items() if v is not None} != selector):
                raise ValueError(f"selector or digest differs from the immutable evidence record for {anchor}")
            results.append({"claim": str(claim), "stance": stance, "evidence": str(anchor),
                            "version": version, "source_sha256": digest, "path": relative,
                            "characters": [start, start + len(exact)], "exact_sha256": exact_sha256})
    claims = {URIRef(result["claim"]) for result in results}
    if not any(claims <= set(graph.objects(subject, GEAS.disputes))
               for subject in graph.subjects(RDF.type, GEAS.Controversy)):
        raise ValueError("Geas export lost the controversy linking both claims")
    if len({result["version"] for result in results}) != 2:
        raise ValueError("the competing claims must reference distinct source versions")
    return sorted(results, key=lambda result: (result["claim"], result["evidence"]))


def pin(fixture):
    graph = read_graph(fixture.turtle)
    corpus = {}
    for relative in sorted(fixture.source_files.values()):
        content = (fixture.checkout / relative).read_bytes()
        corpus[relative] = {"bytes": len(content), "sha256": sha256(content)}
    return {"geas_revision": REVISION, "pack_sha256": sha256((fixture.checkout / PACK).read_bytes()),
            "truth_snapshot": fixture.snapshot, "truth_record_sha256": fixture.snapshot_digest,
            "turtle_sha256": sha256(fixture.turtle), "turtle_bytes": len(fixture.turtle),
            "triples": len(graph), "corpus": corpus, "evidence": verify_evidence(graph, fixture)}


def verify_pin(fixture):
    if pin(fixture) != json.loads(PIN_PATH.read_bytes()):
        raise ValueError("public Geas fixture differs from the pinned export or evidence manifest")


if __name__ == "__main__":
    _, command, checkout, store = sys.argv
    if command != "seed":
        raise SystemExit("expected the internal seed command")
    print(json.dumps(seed(Path(checkout), Path(store))))
