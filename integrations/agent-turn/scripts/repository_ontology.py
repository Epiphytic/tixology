"""Read the repository Turtle roots and their local OWL import closure."""

from dataclasses import dataclass
import os
from pathlib import Path
import re
import subprocess

from rdflib import BNode, Graph, OWL, Literal, URIRef, XSD
from rdflib.exceptions import ParserError
from rdflib.plugins.parsers.notation3 import (
    BadSyntax, RDFSink, SinkParser, decimal_syntax, exponent_syntax, integer_syntax, numberCharsPlus,
)
from rdflib.plugins.serializers.nt import _nt_row

ONTOLOGY = "docs/ontology/"
REPOSITORY = "https://github.com/Epiphytic/tixology/blob/main/"
MODULE_NAME = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*\.ttl")
FAMILIES = {"history", "specification", "vocabulary"}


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



class OntologyError(ValueError):
    def __init__(self, reason, path, **details):
        self.report = {"reason": reason, "path": path, **details}
        super().__init__(f"{reason}: {path}" + "".join(f" ({key}={value})" for key, value in details.items()))


@dataclass
class Ontology:
    paths: list[str]
    root: bytes
    graph: Graph

    def turtle(self):
        return self.root if len(self.paths) == 1 else graph_bytes(self.graph)


def read_ontology(read_file, family):
    """Parse each reachable file once and retain the triples that link modules."""
    if family not in FAMILIES:
        raise ValueError(f"unknown repository ontology: {family}")
    prefix = ONTOLOGY + family + "/"
    root = ONTOLOGY + family + ".ttl"
    paths = []
    seen = set()
    pending = [root]
    graph = Graph()
    root_bytes = b""
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        seen.add(path)
        paths.append(path)
        raw = read_file(path)
        try:
            module = history_graph(raw)
        except (BadSyntax, ParserError, ValueError, AssertionError, UnicodeError) as error:
            raise OntologyError("invalid_turtle", path) from error
        if path == root:
            root_bytes = raw

        imports = []
        for target in sorted(set(module.objects(predicate=OWL.imports)), key=str):
            name = str(target).removeprefix(REPOSITORY + prefix)
            if (family == "vocabulary" or not isinstance(target, URIRef)
                    or not MODULE_NAME.fullmatch(name)):
                raise OntologyError("invalid_ontology_import", path, target=str(target))
            imports.append(prefix + name)
        pending.extend(reversed(imports))

        # Each parser starts a fresh blank-node scope. Keep that scope when
        # adding the triples to the union, even when labels match across files.
        for triple in module:
            graph.add(tuple(BNode(f"m{len(paths)}_{term}") if isinstance(term, BNode) else term
                            for term in triple))
    return Ontology(paths, root_bytes, graph)


def read_worktree_file(repo, path):
    relative = Path(path)
    file = repo / relative
    if any((repo / part).is_symlink() for part in (relative, *relative.parents)):
        raise OntologyError("non_regular_ontology_module", path)
    if not file.is_file():
        raise OntologyError("missing_ontology_module", path)
    return file.read_bytes()


def local_git_environment():
    return dict(os.environ, GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1")


def read_tree_file(git_output, revision, path):
    entry = git_output("ls-tree", "--full-tree", "-z", revision, "--", path)
    if not entry:
        raise OntologyError("missing_ontology_module", path)
    metadata, _, _ = entry.partition(b"\t")
    mode, kind, oid = metadata.split()
    if kind != b"blob" or mode not in (b"100644", b"100755"):
        raise OntologyError("non_regular_ontology_module", path)
    return git_output("cat-file", "blob", oid.decode("ascii"))
