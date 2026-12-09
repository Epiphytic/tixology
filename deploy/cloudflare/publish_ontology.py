#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["rdflib==7.4.0"]
# ///
"""Publish the reviewed repository graphs and verify their signed Turtle exports."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

from rdflib import BNode, Graph, Literal, URIRef, XSD
from rdflib.compare import isomorphic, to_canonical_graph
from rdflib.exceptions import ParserError
from rdflib.plugins.parsers.notation3 import (
    BadSyntax, RDFSink, SinkParser, decimal_syntax, exponent_syntax, integer_syntax, numberCharsPlus,
)
from rdflib.plugins.serializers.nt import _nt_row


HISTORY = "/history/repository/"
HISTORY_V1 = "urn:tixology:repository-history:v1:"
MANIFEST = URIRef(HISTORY_V1 + "manifest")
DESCRIPTOR = URIRef(HISTORY_V1 + "descriptor")
MAX_SHARDS = 64
MAX_RAW_BYTES = 64 * 1024 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}")


class ExactSink(RDFSink):
    def newLiteral(self, text, datatype, language):
        # The RDFLib constructor can coerce lexical forms even with normalization
        # disabled (for example xsd:token). The publisher compares RDF terms,
        # so attach the datatype without converting the lexical value to Python.
        literal = Literal(text, lang=language.lower() if language else None, normalize=False)
        if datatype is not None and datatype != XSD.string:
            literal._datatype = URIRef(datatype)
        return literal


class ExactTurtle(SinkParser):
    def directiveOrStatement(self, text, start):
        if self._baseURI is None:
            end = self.sparqlTok("BASE", text, start)
            if end < 0:
                end = self.tok("base", text, start)
            if end >= 0:
                # RDFLib requires an initial base even for an absolute BASE
                # directive. Seed it from that directive, never the host cwd.
                terms = []
                if self.uri_ref2(text, end, terms) < 0 or not isinstance(terms[0], URIRef):
                    raise ValueError("history BASE must be an absolute IRI")
                self._baseURI = str(terms[0])
        return super().directiveOrStatement(text, start)

    def nodeOrLiteral(self, text, start, terms):
        start = self.skipSpace(text, start)
        if start >= 0 and text[start] in numberCharsPlus:
            # Use the pinned parser's Turtle numeric tokens without evaluating
            # them. A bare number still has an RDF lexical form.
            for syntax, datatype in ((exponent_syntax, XSD.double), (decimal_syntax, XSD.decimal),
                                     (integer_syntax, XSD.integer)):
                token = syntax.match(text, start)
                if token:
                    terms.append(self._store.newLiteral(token[0], datatype, None))
                    return token.end()
        return super().nodeOrLiteral(text, start, terms) if start >= 0 else start


class HistoryGraph(Graph):
    def __init__(self):
        super().__init__()
        self.blanks = {}

    def add(self, triple):
        # Assign labels in parse order, independent of RDFLib's random labels.
        return super().add(tuple(self.blanks.setdefault(term, BNode(f"b{len(self.blanks)}"))
                                 if isinstance(term, BNode) else term for term in triple))


def history_graph(raw):
    graph = HistoryGraph()
    try:
        ExactTurtle(ExactSink(graph), turtle=True).loadBuf(raw)
    except AssertionError as error:
        if str(error) != "With no base URI, cannot deal with relative URIs":
            raise
        raise ValueError("relative history IRIs require an absolute in-document BASE") from error
    return graph


def statement(triple):
    # RDFLib's N-Triples serializer leaves certain control characters literal.
    return re.sub(r"[\x00-\x1f]", lambda m: f"\\u{ord(m[0]):04x}", _nt_row(triple)[:-1]).encode() + b"\n"


def graph_bytes(graph):
    return b"".join(sorted(map(statement, graph)))


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def blank_terms(triple):
    return (term for term in triple if isinstance(term, BNode))


def components(graph):
    named = []
    incident = {}
    for triple in graph:
        blanks = list(blank_terms(triple))
        if not blanks:
            named.append((triple,))
        for blank in blanks:
            incident.setdefault(blank, set()).add(triple)

    groups = named
    while incident:
        pending = [next(iter(incident))]
        component = set()
        while pending:
            for triple in incident.pop(pending.pop(), ()):
                if triple not in component:
                    component.add(triple)
                    pending.extend(blank_terms(triple))
        groups.append(tuple(component))
    return groups


def scope_blanks(graph, prefix):
    labels = sorted({term for triple in graph for term in blank_terms(triple)})
    replacements = {label: BNode(f"{prefix}{index}") for index, label in enumerate(labels)}
    return (tuple(replacements.get(term, term) for term in triple) for triple in graph)


def canonical_graph_bytes(graph):
    ground = []
    blank_components = []
    for group in components(graph):
        if len(group) == 1 and not any(blank_terms(group[0])):
            ground.append(statement(group[0]))
            continue
        component = Graph()
        for triple in group:
            component.add(triple)
        blank_components.append(graph_bytes(scope_blanks(to_canonical_graph(component), "b")))

    for index, raw in enumerate(sorted(blank_components)):
        ground.extend(map(statement, scope_blanks(history_graph(raw), f"c{index}b")))
    return b"".join(sorted(ground))


def manifest_source(source):
    return "history-v1-manifest-" + source.removeprefix("history-")


def shard_source(sha):
    return "history-v1-shard-" + sha


def snapshot_records(source, export):
    manifest = export(manifest_source(source))
    direct = export(source)
    if manifest is not None and direct is not None:
        raise ValueError("both direct and manifest history sources exist")
    return manifest, direct


def reconstruct(source, manifest, export):
    triples = list(history_graph(manifest))
    if len(triples) != 1 or triples[0][:2] != (MANIFEST, DESCRIPTOR):
        raise ValueError("invalid history manifest")
    literal = triples[0][2]
    if not isinstance(literal, Literal) or literal.language or literal.datatype:
        raise ValueError("invalid history manifest descriptor")
    descriptor = json.loads(literal)
    if not isinstance(descriptor, list) or len(descriptor) != 4:
        raise ValueError("invalid history manifest descriptor")
    binding, total, graph_sha, shards = descriptor
    if (binding != source or type(total) is not int or total < 1 or not valid_sha(graph_sha)
            or not isinstance(shards, list) or not 1 <= len(shards) <= MAX_SHARDS
            or not all(isinstance(shard, list) and len(shard) == 2
                       and valid_sha(shard[0]) and type(shard[1]) is int and 0 < shard[1] <= total
                       for shard in shards)
            or sum(count for _, count in shards) != total):
        raise ValueError("invalid history manifest descriptor")

    complete = Graph()
    verified = {}
    for index, (sha, count) in enumerate(shards):
        if sha not in verified:
            read = export(shard_source(sha))
            if read is None:
                raise ValueError("history snapshot incomplete for this identity: missing shard")
            graph = history_graph(read)
            if not graph or digest(canonical_graph_bytes(graph)) != sha:
                raise ValueError("history snapshot incomplete for this identity: shard digest mismatch")
            verified[sha] = graph
        graph = verified[sha]
        if len(graph) != count:
            raise ValueError("history shard count does not match the manifest")
        for triple in scope_blanks(graph, f"s{index}b"):
            if triple in complete:
                raise ValueError("history snapshot has overlapping shards")
            complete.add(triple)
    raw = canonical_graph_bytes(complete)
    if len(complete) != total or digest(raw) != graph_sha:
        raise ValueError("history snapshot graph does not match the manifest")
    return raw


def valid_sha(value):
    return isinstance(value, str) and SHA256.fullmatch(value) is not None


def read_history(source, export):
    manifest, direct = snapshot_records(source, export)
    return direct if manifest is None else reconstruct(source, manifest, export)


def write_immutable(source, raw, export, upload, matches):
    before = export(source)
    if before is not None:
        if matches(before):
            return False
        raise ValueError(f"immutable history source {source} contains different content")
    try:
        upload(source, raw)
    except subprocess.CalledProcessError:
        after = export(source)
        if after is not None and matches(after):
            return False
        raise
    after = export(source)
    if after is None or not matches(after):
        raise ValueError(f"signed export of {source} does not match the reviewed graph")
    return True


def pack_shards(graph, fits):
    # Use complete blank-node components as the indivisible packing unit.
    groups = sorted(components(graph), key=graph_bytes)
    pending = [groups]
    shards = []
    while pending:
        group = pending.pop()
        physical = Graph()
        for component in group:
            for triple in component:
                physical.add(triple)
        # Reject an over-limit component before canonicalizing its blank nodes.
        if fits(shard_source("0" * 64), graph_bytes(physical)):
            raw = canonical_graph_bytes(physical)
            sha = digest(raw)
            if fits(shard_source(sha), raw):
                shards.append((sha, raw, len(physical)))
                continue
        if len(group) < 2:
            raise ValueError("a history statement or blank-node component does not fit the publication limits")
        middle = len(group) // 2
        pending.extend((group[middle:], group[:middle]))
        if len(shards) + len(pending) > MAX_SHARDS:
            raise ValueError("history snapshot exceeds the shard limit")
    return shards


def publish_history(raw, source, export, upload, fits):
    if len(raw) > MAX_RAW_BYTES:
        raise ValueError("history snapshot exceeds the raw input limit")
    expected = history_graph(raw)
    manifest, direct = snapshot_records(source, export)

    def matches_direct(data):
        return isomorphic(expected, history_graph(data))

    if direct is not None:
        if not matches_direct(direct):
            raise ValueError("immutable history source contains a different graph")
        return "verified"
    if manifest is None and fits(source, raw):
        result = write_immutable(source, raw, export, upload, matches_direct)
        if export(manifest_source(source)) is not None:
            raise ValueError("manifest history source appeared during direct publication")
        return "published" if result else "verified"
    if manifest is not None:
        if reconstruct(source, manifest, export) != canonical_graph_bytes(expected):
            raise ValueError("immutable history manifest contains a different graph")
        return "verified"
    if not expected:
        raise ValueError("empty history snapshot does not fit the direct publication limits")

    shards = pack_shards(expected, fits)
    original = canonical_graph_bytes(expected)
    descriptor = json.dumps([source, len(expected), digest(original), [[sha, count] for sha, _, count in shards]],
                            separators=(",", ":"))
    manifest = statement((MANIFEST, DESCRIPTOR, Literal(descriptor)))
    binding = manifest_source(source)
    if not fits(binding, manifest):
        raise ValueError("history manifest does not fit the publication limits")
    if reconstruct(source, manifest, {shard_source(sha): data for sha, data, _ in shards}.get) != original:
        raise ValueError("planned history snapshot does not match the reviewed graph")
    for sha, data, _ in shards:
        write_immutable(shard_source(sha), data, export, upload,
                        lambda read: canonical_graph_bytes(history_graph(read)) == data)
    if export(source) is not None:
        raise ValueError("direct history source appeared before manifest publication")
    result = write_immutable(binding, manifest, export, upload, lambda data: graph_bytes(history_graph(data)) == manifest)
    if read_history(source, export) != original:
        raise ValueError("signed history export does not match the reviewed graph")
    return "published" if result else "verified"


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args], text=True).strip()


def require_current_main(repo, revision):
    advertised = git(repo, "ls-remote", "--exit-code", "origin", "refs/heads/main")
    if advertised.split() != [revision, "refs/heads/main"]:
        raise ValueError("origin/main changed; retry at its current revision")


def reconcile(raw, export, upload, immutable):
    expected = Graph().parse(data=raw, format="turtle")

    def matches(data):
        return data is not None and isomorphic(expected, Graph().parse(data=data, format="turtle"))

    before = export()
    if matches(before):
        return "verified"
    if before is not None and immutable:
        raise ValueError("immutable history source contains a different graph")
    upload()
    if not matches(export()):
        raise ValueError("signed export does not match the reviewed graph")
    return "published"


def export_source(cli, destination, source):
    selector = json.dumps(dict(mode="import", destination=destination, source=source)).encode()
    read = subprocess.run([*cli, "export", "turtle", "-"], input=selector, capture_output=True)
    if read.returncode == 0:
        return read.stdout
    if b"HTTP 404" in read.stderr and b'"error":"graph not found"' in read.stderr:
        return None
    sys.stderr.buffer.write(read.stderr)
    read.check_returncode()


def history_fit(cli, revision):
    limits = None
    keys = ("max_parts", "max_bytes", "max_statements", "max_part_bytes")

    def fits(source, raw):
        nonlocal limits
        if len(raw) > MAX_RAW_BYTES:
            return False
        if limits is None:
            caps = json.loads(subprocess.check_output([*cli, "request", "GET", "/imports/rdf-stage"]))
            if caps.get("protocol") != "rdf-stage-v1":
                raise ValueError("repository history publication requires rdf-stage-v1")
            limits = [caps.get(key) for key in keys] + [caps.get("manifest_wire", {}).get("max_begin_body_bytes")]
            if any(type(limit) is not int or limit < 1 for limit in limits):
                raise ValueError("invalid rdf-stage-v1 publication limits")
        packed = subprocess.run([*cli, "import", "turtle", HISTORY, source, "-", "--preflight"],
                                input=raw, capture_output=True)
        if packed.returncode:
            if packed.returncode == 2 and re.search(rb"(?m)^tix: (?:Turtle document exceeds \d+ distinct blank nodes|"
                         rb"RDF packing v1 exceeds \d+ parts|"
                         rb"RDF emitted statement \d+ exceeds \d+ encoded bytes)$", packed.stderr):
                return False
            sys.stderr.buffer.write(packed.stderr)
            packed.check_returncode()
        preflight = json.loads(packed.stdout)
        encoded = preflight["manifest"]
        manifest = bytes.fromhex(encoded)
        if (preflight["raw_sha256"] != digest(raw) or manifest[:12] != b"TIXRDF11\0\0\0\0"
                or len(manifest) < 16 or (len(manifest) - 16) % 40):
            raise ValueError("invalid RDF v1 preflight manifest")
        count = struct.unpack_from(">I", manifest, 12)[0]
        parts = [struct.unpack_from(">II", manifest, offset) for offset in range(16, len(manifest), 40)]
        if (count != len(parts) or count > 1280
                or any(not (0 < size <= 49152 and 0 < statements <= 256) for size, statements in parts)):
            raise ValueError("invalid RDF v1 preflight parts")
        envelope = json.dumps(dict(destination=HISTORY, source=source, policy="conflict_on_change",
                                   operation=revision, expected_version=2**63 - 1, manifest=encoded),
                              separators=(",", ":")).encode()
        required = (count, sum(size for size, _ in parts), sum(statements for _, statements in parts),
                    max((size for size, _ in parts), default=0), len(envelope))
        return all(size <= limit for size, limit in zip(required, limits))

    return fits


def signed_cli(args):
    cli = [args.tix, "--origin", args.origin, "--project", args.project]
    if args.profile:
        cli.extend(["--profile", args.profile])
    return cli


def publish(args):
    repo = args.repo.resolve()
    revision = args.revision
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("use the full reviewed main commit")
    require_current_main(repo, revision)
    cli = signed_cli(args)
    for name in ("history", "vocabulary", "specification"):
        path = "docs/ontology/" + name + ".ttl"
        raw = subprocess.check_output(["git", "-C", repo, "show", f"{revision}:{path}"])
        immutable = name == "history"
        destination = HISTORY if immutable else "/spec/repository/"
        source = name
        if immutable:
            last_change = git(repo, "log", "--first-parent", "-1", "--format=%H", revision, "--", path)
            source = f"history-{last_change[:12]}"

        def export(binding):
            return export_source(cli, destination, binding)

        def upload(binding, data):
            require_current_main(repo, revision)
            policy = "conflict_on_change" if immutable else "trust_import"
            subprocess.run([*cli, "import", "turtle", destination, binding, "-", "--policy", policy,
                            "--operation", revision],
                           input=data, stdout=subprocess.DEVNULL, check=True)

        if immutable:
            result = publish_history(raw, source, export, upload, history_fit(cli, revision))
        else:
            result = reconcile(raw, lambda: export(source), lambda: upload(source, raw), False)
        print(json.dumps(dict(revision=revision, source=source, destination=destination, result=result,
                              git_file_sha256=hashlib.sha256(raw).hexdigest())), flush=True)
    require_current_main(repo, revision)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--revision", help="publish the reviewed main commit")
    action.add_argument("--read-history", metavar="SOURCE", help="export a repository history snapshot as Turtle")
    parser.add_argument("--origin", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--profile")
    parser.add_argument("--tix", default="tix")
    try:
        args = parser.parse_args()
        if args.read_history:
            if not re.fullmatch(r"history-[0-9a-f]{7,40}", args.read_history):
                raise ValueError("use a repository history source name such as history-0123456789ab")
            cli = signed_cli(args)
            raw = read_history(args.read_history, lambda source: export_source(cli, HISTORY, source))
            if raw is None:
                raise ValueError("repository history snapshot not found")
            sys.stdout.buffer.write(raw)
        else:
            publish(args)
    except (ValueError, OSError, BadSyntax, ParserError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Repository ontology command failed: {error}\n")
