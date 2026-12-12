"""Run signed graph replay checks in a disposable local project."""

import argparse
from functools import partial
from contextlib import chdir
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from rdflib import BNode, Graph
from rdflib.compare import isomorphic

from geas_fixture import build, verify_pin
from run import ROOT, native, worker

sys.path.insert(0, str(ROOT / "deploy/cloudflare"))
import publish_ontology as publication


def check_graph(raw, exported):
    assert exported is not None, "no graph exported from the signed project"
    assert isomorphic(publication.history_graph(raw), publication.history_graph(exported))


def check_literal_identity():
    # Equal instants with different lexical forms are distinct RDF terms.
    raw = b'<urn:a> <urn:b> "2026-12-12T00:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .\n'
    try:
        check_graph(raw, raw.replace(b"Z", b"+00:00"))
    except AssertionError:
        return
    raise AssertionError("datetime lexical drift not detected")


def reordered(raw):
    graph = publication.history_graph(raw)
    # Use RDF terms to avoid rewriting labels inside literal strings.
    blanks = {}
    renamed = Graph()
    for triple in graph:
        renamed.add(tuple(blanks.setdefault(term, BNode(f"renamed{len(blanks)}"))
                          if isinstance(term, BNode) else term for term in triple))
    lines = list(map(publication.statement, renamed))
    result = b"".join(sorted(lines, reverse=True))
    if result == raw and len(lines) > 1:
        result = b"".join(sorted(lines))
    check_graph(raw, result)
    return result


def qualify(cli, revision, graphs):
    subprocess.run([*cli, "bootstrap"], check=True, stdout=subprocess.DEVNULL)
    publisher = publication.SignedPublication(cli, revision, lambda: None)

    def replay(destination, name, raw):
        binding = {"destination": destination, "source": name}

        def proof():
            return publisher.request("POST", "/imports/rdf-stage/checksum", binding)

        def check():
            check_graph(raw, publication.export_source(cli, destination, name))

        check()
        initial = proof()
        assert initial["version"] == 1, initial
        for operation, content in (("repeat", raw), ("reorder", reordered(raw))):
            # Distinct operation IDs rule out replay of a cached commit receipt.
            subprocess.run([*publisher.command(destination, name), "--operation", operation],
                           input=content, check=True, stdout=subprocess.DEVNULL, timeout=240)
            assert proof() == initial, (name, operation)
            check()
        print(name, "default and reordered imports preserved version 1", flush=True)

    for name in ("fluoridation", "vocabulary", "specification"):
        destination = "/spec/geas/" if name == "fluoridation" else publication.REPOSITORY_SPEC
        raw = graphs[name]
        assert publisher.reconcile(destination, name, raw) == "published"
        replay(destination, name, raw)

    # The pinned inputs need not contain any blanks. Always exercise shared
    # identity and distinct blank nodes in a separate source on the same host.
    blank = (b"<urn:start> <urn:link> _:shared .\n_:shared <urn:next> _:leaf .\n"
             b'_:leaf <urn:value> "_:shared" .\n')
    assert publisher.reconcile(publication.REPOSITORY_SPEC, "blanks", blank) == "published"
    replay(publication.REPOSITORY_SPEC, "blanks", blank)

    source = "history-" + revision[:12]
    history = graphs["history"]
    assert publication.publish_history(history, source, publisher) == "published"

    def export(name):
        return publication.export_source(cli, publication.HISTORY, name)

    check_graph(history, publication.read_history(source, export))
    manifest = publication.manifest_source(source)
    index = export(manifest)
    if index is None:
        replay(publication.HISTORY, source, history)
    else:
        _, _, shards = publication.decode_history_manifest(source, index)
        for digest, _ in shards:
            name = publication.shard_source(digest)
            replay(publication.HISTORY, name, export(name))
        replay(publication.HISTORY, manifest, index)
    assert publication.publish_history(history, source, publisher) == "verified"
    check_graph(history, publication.read_history(source, export))


def main():
    if not __debug__:
        raise SystemExit("graph qualification requires assertions")
    check_literal_identity()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    args = parser.parse_args()
    if not os.environ.get("GEAS_CHECKOUT"):
        parser.error("set GEAS_CHECKOUT to the pinned Geas checkout")
    upstream = Path(os.environ["GEAS_CHECKOUT"]).resolve()
    cli = args.cli.resolve()
    host = (partial(native, executable=args.native.resolve() if args.native else None)
            if args.host == "native" else
            partial(worker, config=args.worker_config.resolve() if args.worker_config else None))

    def git(*cmd):
        return subprocess.check_output(["git", *cmd], cwd=ROOT, env=publication.local_git_environment())

    revision = git("rev-parse", "HEAD").decode().strip()
    graphs = {name: publication.read_ontology(
        lambda path: publication.read_tree_file(git, revision, path), name).turtle()
        for name in ("specification", "vocabulary", "history")}
    with TemporaryDirectory(prefix="tix-graph-roundtrip-") as folder:
        base = Path(folder)
        fixture = build(upstream, base)
        verify_pin(fixture)
        graphs["fluoridation"] = fixture.turtle
        for key in list(os.environ):
            if key.startswith("TIXOLOGY_"):
                del os.environ[key]
        os.environ.update(XDG_CONFIG_HOME=str(base / "config"), XDG_STATE_HOME=str(base / "state"),
                          CLOUDFLARE_DEV_REGISTRY_PATH=str(base / "registry"),
                          CLOUDFLARE_CF_FETCH_ENABLED="false")
        with host(base / "server") as origin, chdir(base):
            os.environ["TIXOLOGY_SECRET_KEY"] = f"{1:064x}"
            qualify([cli, "--origin", origin, "--project", "roundtrip"], revision, graphs)


if __name__ == "__main__":
    main()
