"""Hash repository Turtle sources and plan a local patch from an accepted base."""

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from difflib import SequenceMatcher
import hashlib
from itertools import accumulate
from math import factorial
import os
from pathlib import Path
import re
import stat
import struct
import subprocess

from rdflib import BNode, Graph, Literal, OWL, URIRef, XSD
from rdflib.plugins.parsers.notation3 import BadSyntax

from publish_ontology import MAX_RAW_BYTES, MAX_SHARDS, blank_terms, canonical_graph_bytes, components
from repository_ontology import (
    FAMILIES, MODULE_NAME, ONTOLOGY, REPOSITORY, ExactSink, ExactTurtle, HistoryGraph,
    OntologyError, history_graph, local_git_environment, read_ontology, read_tree_file, statement,
)


MANIFEST_PROFILE = "tixology-repository-manifest-v1"
GRAPH_PROFILE = "tixology-canonical-graph-v1"
# A staged history snapshot can contain up to 64 direct-import shards.
MAX_SHARD_TRIPLES = 2048
MAX_TRIPLES = MAX_SHARDS * MAX_SHARD_TRIPLES
MAX_MODULES = 128
MAX_DIRECTORY_ENTRIES = 4096
MAX_SOURCE_LINES = 1_000_000
MAX_COMPONENT_BLANKS = 8
MAX_CANONICAL_WORK = 65_536
MAX_DIFF_WORK = 4_000_000
COMMENT = re.compile(r"#[^\r\n]*")
LINE_END = re.compile(r"[ \t]*(?:\r?\n|\Z)")
PATCH_BLANK_LABEL = re.compile(r"_:tixsync_*")
ABSOLUTE_IRI = re.compile(r'[A-Za-z][A-Za-z0-9+.-]*:[^\x00-\x20<>"{}|^\x60\\]*')


@dataclass(frozen=True)
class SourceManifest:
    entries: tuple[tuple[str, str], ...]
    manifest_sha256: str
    graph_sha256: str
    manifest_profile: str = MANIFEST_PROFILE
    graph_profile: str = GRAPH_PROFILE


@dataclass(frozen=True)
class Conflict:
    reason: str
    paths: tuple[str, ...]
    subjects: tuple[str, ...]


@dataclass(frozen=True)
class PatchPlan:
    patch: bytes = b""
    conflicts: tuple[Conflict, ...] = ()
    changed_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Family:
    name: str

    def __post_init__(self):
        if self.name not in FAMILIES:
            raise ValueError(f"unknown repository ontology: {self.name}")

    @property
    def root(self):
        return ONTOLOGY + self.name + ".ttl"

    @property
    def prefix(self):
        return ONTOLOGY + self.name + "/"

    def permits(self, path):
        return isinstance(path, str) and (path == self.root or (
            self.name != "vocabulary" and path.startswith(self.prefix)
            and len(path) - len(self.prefix) <= 255
            and MODULE_NAME.fullmatch(path[len(self.prefix):]) is not None
        ))

    def import_path(self, term):
        if isinstance(term, URIRef) and term.startswith(REPOSITORY + self.prefix):
            path = term[len(REPOSITORY):]
            if self.permits(path):
                return path
        return None


class _Budget:
    def __init__(self):
        self.triples = 0
        self.expanded = 0
        self.canonical_work = 0

    def add(self, triple):
        subject, predicate, obj = triple
        if (not isinstance(subject, (URIRef, BNode)) or not isinstance(predicate, URIRef)
                or not isinstance(obj, (URIRef, BNode, Literal))):
            raise ValueError("invalid RDF triple")
        self.triples += 1
        self.expanded += len(statement(triple))
        if self.triples > MAX_TRIPLES or self.expanded > MAX_RAW_BYTES:
            raise ValueError("expanded ontology exceeds the RDF input limit")

    def component(self, triples):
        count = len({term for triple in triples for term in blank_terms(triple)})
        if count:
            # Bound the search even when every blank node has the same shape.
            if count > MAX_COMPONENT_BLANKS or len(triples) > MAX_SHARD_TRIPLES:
                raise ValueError("blank-node component exceeds the canonicalization limit")
            self.canonical_work += len(triples) * (factorial(count) + len(triples))
            if self.canonical_work > MAX_CANONICAL_WORK:
                raise ValueError("ontology exceeds the canonicalization work limit")


@dataclass(frozen=True)
class _Span:
    start: int
    end: int
    triples: frozenset
    comments: tuple[str, ...]


class _SourceGraph(HistoryGraph):
    def __init__(self, budget):
        super().__init__()
        self.budget = budget
        self.current = set()

    def add(self, triple):
        self.budget.add(triple)
        super().add(triple)
        self.current.add(tuple(self.blanks.get(term, term) for term in triple))
        return self


class _SourceTurtle(ExactTurtle):
    """Record boundaries and asserted triples using the lexical Turtle parser."""

    def __init__(self, graph):
        super().__init__(ExactSink(graph), turtle=True)
        self.graph = graph
        self.spans = []
        self.comments = {}

    def skipSpace(self, text, start):
        end = super().skipSpace(text, start)
        if end > start:
            # The parent skipped only whitespace and comments in this range.
            for match in COMMENT.finditer(text, start, end):
                self.comments[match.start()] = match.group()
        return end

    def directiveOrStatement(self, text, start):
        self.graph.current.clear()
        self.comments.clear()
        end = super().directiveOrStatement(text, start)
        if self.graph.current:
            comments = tuple(value for pos, value in sorted(self.comments.items()) if pos < end)
            self.spans.append(_Span(start, end, frozenset(self.graph.current), comments))
        return end


@dataclass(frozen=True)
class _Module:
    text: str
    triples: Graph
    spans: tuple[_Span, ...]


def _parse_module(raw, budget):
    text = raw.decode("utf-8")
    graph = _SourceGraph(budget)
    parser = _SourceTurtle(graph)
    # Keep the BOM in the stored text. Offsets are relative to the parsed text.
    parser.loadBuf(text.removeprefix("\ufeff"))
    return _Module(text, graph, tuple(parser.spans))


def checked_committed_graph(raw: bytes) -> Graph:
    """Parse a signed publication using the same budgets as module patches."""
    if len(raw) > MAX_RAW_BYTES or raw.count(b"\n") > MAX_SOURCE_LINES:
        raise ValueError("committed RDF payload exceeds the repository source limits")
    graph = _parse_module(raw, _Budget()).triples
    _remote_units(graph)
    return graph


def _validate_modules(family, modules):
    if len(modules) > MAX_MODULES:
        raise ValueError("ontology exceeds the module count limit")
    size = lines = 0
    seen = {}
    for path, raw in modules.items():
        if not family.permits(path):
            raise ValueError(f"path is outside the declared ontology family: {path!r}")
        alias = seen.setdefault(path.lower(), path)
        if alias != path:
            raise ValueError(f"case alias in ontology module paths: {alias}, {path}")
        if not isinstance(raw, bytes):
            raise ValueError(f"ontology module must contain bytes: {path}")
        size += len(raw)
        if size > MAX_RAW_BYTES:
            raise ValueError("ontology exceeds the raw input limit")
        lines += raw.count(b"\n") + (bool(raw) and not raw.endswith(b"\n"))
        if lines > MAX_SOURCE_LINES:
            raise ValueError("ontology exceeds the source line limit")


def _read_snapshot(family, modules):
    _validate_modules(family, modules)
    parsed = {}
    budget = _Budget()

    def read(path):
        if path not in modules:
            raise OntologyError("missing_ontology_module", path)
        raw = modules[path]
        try:
            parsed[path] = _parse_module(raw, budget)
        except (BadSyntax, UnicodeError, AssertionError, RecursionError) as error:
            raise OntologyError("invalid_turtle", path) from error
        return raw

    ontology = read_ontology(read, family.name)
    groups = components(ontology.graph)
    for group in groups:
        budget.component(group)
    return ontology.graph, parsed


def source_manifest(family: str, modules: Mapping[str, bytes]) -> SourceManifest:
    """Hash reachable source bytes and the canonical RDF graph independently."""
    graph, parsed = _read_snapshot(_Family(family), modules)
    entries = [(path, hashlib.sha256(modules[path]).digest()) for path in sorted(parsed, key=str.encode)]
    wire = bytearray(MANIFEST_PROFILE.encode("ascii") + b"\n" + struct.pack(">I", len(entries)))
    for path, digest in entries:
        encoded = path.encode("utf-8")
        wire.extend(struct.pack(">I", len(encoded)) + encoded + digest)
    return SourceManifest(
        tuple((path, digest.hex()) for path, digest in entries),
        hashlib.sha256(wire).hexdigest(),
        hashlib.sha256(canonical_graph_bytes(graph)).hexdigest(),
    )


def _entry_names(directory):
    with os.scandir(directory) as candidates:
        for index, entry in enumerate(candidates):
            if index >= MAX_DIRECTORY_ENTRIES:
                raise ValueError("ontology exceeds the directory entry limit")
            yield entry.name


def _require_exact_case(directory, name):
    alias = False
    for candidate in _entry_names(directory):
        if candidate == name:
            return
        alias |= candidate.lower() == name.lower()
    if alias:
        raise ValueError(f"ontology path has a filesystem case alias: {name}")
    raise FileNotFoundError(name)


def _open_directory(repo, parts):
    options = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor = os.open(repo, options)
    for part in parts:
        try:
            _require_exact_case(descriptor, part)
            next_descriptor = os.open(part, options, dir_fd=descriptor)
        finally:
            os.close(descriptor)
        descriptor = next_descriptor
    return descriptor


def _read_worktree_regular(repo, path, limit):
    # A symlink substituted during a read cannot redirect any directory open.
    *parents, name = path.split("/")
    try:
        directory = _open_directory(repo, parents)
        try:
            _require_exact_case(directory, name)
            file = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        finally:
            os.close(directory)
        with os.fdopen(file, "rb") as stream:
            if not stat.S_ISREG(os.fstat(file).st_mode):
                raise OntologyError("non_regular_ontology_module", path)
            return _read_limited(stream, limit)
    except FileNotFoundError as error:
        raise OntologyError("missing_ontology_module", path) from error
    except OSError as error:
        raise OntologyError("non_regular_ontology_module", path) from error


def _read_limited(stream, limit):
    raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("ontology exceeds the raw input limit")
    return raw


def _load_snapshot(family, paths, read):
    modules = {}
    remaining = MAX_RAW_BYTES
    for path in sorted({family.root, *paths}):
        if not family.permits(path):
            raise ValueError(f"path is outside the declared ontology family: {path!r}")
        if len(modules) >= MAX_MODULES:
            raise ValueError("ontology exceeds the module count limit")
        modules[path] = read(path, remaining)
        remaining -= len(modules[path])
    _read_snapshot(family, modules)
    return modules


def _worktree_paths(repo, family):
    try:
        directory = _open_directory(repo, family.prefix.rstrip("/").split("/"))
    except FileNotFoundError:
        return []
    except OSError as error:
        raise OntologyError("non_regular_ontology_module", family.prefix) from error
    paths = []
    try:
        for name in _entry_names(directory):
            path = family.prefix + name
            if family.permits(path):
                paths.append(path)
            elif family.permits(path.lower()):
                raise ValueError(f"ontology file has a filesystem case alias: {path}")
    finally:
        os.close(directory)
    return paths


def read_worktree_snapshot(repo: Path, family: str) -> dict[str, bytes]:
    """Read the worktree without following module or parent-directory symlinks."""
    family = _Family(family)
    paths = [] if family.name == "vocabulary" else _worktree_paths(repo, family)
    return _load_snapshot(family, paths, lambda path, limit: _read_worktree_regular(repo, path, limit))


def read_git_snapshot(repo: Path, revision: str, family: str) -> dict[str, bytes]:
    """Read exact blobs from a full commit OID without changing Git state."""
    family = _Family(family)
    if not isinstance(revision, str) or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", revision):
        raise ValueError("an accepted full Git commit OID is required")
    environment = local_git_environment()
    # The caller-selected repository controls the object and reference lookup.
    for key in ("GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE",
                "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE",
                "GIT_GLOB_PATHSPECS", "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS"):
        environment.pop(key, None)
    environment["GIT_LITERAL_PATHSPECS"] = "1"

    def git(*args, output_limit=MAX_RAW_BYTES):
        try:
            with subprocess.Popen(["git", "-C", str(repo), *args], env=environment,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
                try:
                    raw = _read_limited(process.stdout, output_limit)
                except ValueError:
                    process.kill()
                    raise
                if process.wait():
                    raise ValueError(f"cannot read Git snapshot at {revision}")
                return raw
        except OSError as error:
            raise ValueError(f"cannot read Git snapshot at {revision}") from error

    if git("cat-file", "-t", revision) != b"commit\n":
        raise ValueError("the accepted Git OID must identify a commit")
    paths = []
    if family.name != "vocabulary":
        raw = git("ls-tree", "-z", revision, "--", family.prefix.removesuffix("/"))
        if raw and not raw.startswith(b"040000 tree "):
            raise OntologyError("non_regular_ontology_module", family.prefix)
        tree = git("ls-tree", "-z", revision, "--", family.prefix,
                   output_limit=MAX_DIRECTORY_ENTRIES * 512)
        rows = tree.split(b"\0")[:-1]
        if len(rows) > MAX_DIRECTORY_ENTRIES:
            raise ValueError("ontology exceeds the directory entry limit")
        for row in rows:
            if row:
                path = row.split(b"\t", 1)[1].decode("utf-8", errors="surrogateescape")
                if family.permits(path):
                    paths.append(path)
                elif family.permits(path.lower()):
                    raise ValueError(f"ontology file has a Git path case alias: {path}")

    def read(path, limit):
        def bounded_git(*args):
            return git(*args, output_limit=limit if args[:2] == ("cat-file", "blob") else 512)

        return read_tree_file(bounded_git, revision, path)

    return _load_snapshot(family, paths, read)


@dataclass
class _Units:
    triples: dict[bytes, tuple]
    owners: dict[bytes, list[tuple[str, tuple]]]

    @property
    def counts(self):
        return Counter({key: len(owners) if _has_blanks(self.triples[key]) else 1
                        for key, owners in self.owners.items()})


def _has_blanks(group):
    return any(term for triple in group for term in blank_terms(triple))


def _key(group):
    if _has_blanks(group):
        return canonical_graph_bytes(_graph(group))
    return statement(group[0])


def _graph(triples):
    graph = Graph()
    for triple in triples:
        graph.add(triple)
    return graph


def _units(graphs):
    triples = {}
    owners = defaultdict(list)
    for path, graph in sorted(graphs.items()):
        for group in components(graph):
            key = _key(group)
            triples[key] = group
            owners[key].append((path, group))
    return _Units(triples, owners)


def _slots(group):
    named = {(str(subject), str(predicate)) for subject, predicate, _ in group
             if isinstance(subject, URIRef)}
    # An unanchored component has no stable identity across snapshots.
    return named or {("", "")}


def _remote_units(remote):
    if not isinstance(remote, Graph) or remote.context_aware:
        raise ValueError("supply one authoritative RDF graph")
    budget = _Budget()
    graph = Graph()
    sink = ExactSink(graph)
    seen_iris = set()
    for subject, predicate, obj in remote:
        iris = (subject, predicate, obj, obj.datatype if isinstance(obj, Literal) else None)
        for term in iris:
            if isinstance(term, URIRef) and term not in seen_iris:
                if not ABSOLUTE_IRI.fullmatch(term):
                    raise ValueError(f"invalid absolute RDF IRI: {term!r}")
                seen_iris.add(term)
        if isinstance(obj, Literal) and (obj.language or obj.datatype == XSD.string):
            obj = sink.newLiteral(str(obj), obj.datatype, obj.language)
        triple = (subject, predicate, obj)
        budget.add(triple)
        graph.add(triple)
    for group in components(graph):
        budget.component(group)
    return _units({"": graph})


def _delta_slots(before, after, triples):
    changes = defaultdict(dict)
    for key in before.keys() | after.keys():
        delta = after[key] - before[key]
        if delta:
            group = triples[key]
            if len(group) == 1 and group[0][1] == OWL.imports and not _has_blanks(group):
                changes[tuple(map(str, group[0]))][key] = delta
            else:
                for slot in _slots(group):
                    changes[slot][key] = delta
    return changes


def _conflict(reason, paths, subjects):
    return Conflict(reason, tuple(sorted(set(paths))), tuple(sorted(set(subjects) - {""})))


def _path_owners(units):
    subjects = defaultdict(set)
    slots = defaultdict(set)
    for key, group in units.triples.items():
        paths = {path for path, _ in units.owners[key]}
        for subject, predicate in _slots(group):
            if subject:
                subjects[subject].update(paths)
                slots[(subject, predicate)].update(paths)
    return subjects, slots


def _place(group, owners, mapping, reachable, fallback, anonymous_owners):
    subjects, slots = owners
    locations = set(anonymous_owners if _slots(group) == {("", "")} else ())
    for subject, predicate in _slots(group):
        choices = slots.get((subject, predicate)) or subjects.get(subject)
        if choices:
            locations.update(choices)
        elif subject in mapping and reachable is not None:
            locations.add(mapping[subject])
    if not locations:
        return fallback, set()
    if len(locations) != 1 or (reachable is not None and not locations <= reachable):
        return None, locations
    return next(iter(locations)), set()


def _reachable(family, imports):
    seen = set()
    pending = [family.root]
    while pending:
        path = pending.pop()
        if path not in seen:
            seen.add(path)
            pending.extend(imports[path])
    return seen


def _render(module, removed, added):
    text = module.text if module else ""
    source = text.removeprefix("\ufeff")
    newline = "\r\n" if "\r\n" in source else "\n"
    collision = max((len(match[0]) for match in PATCH_BLANK_LABEL.finditer(source)), default=8)
    prefix = "tixsync" + "_" * max(0, collision - 8)
    labels = {}

    def emit(triple):
        terms = tuple(labels.setdefault(term, BNode(f"{prefix}{len(labels)}"))
                      if isinstance(term, BNode) else term for term in triple)
        return statement(terms).decode("utf-8").rstrip("\n") + newline

    # If one Turtle statement mixes ground and blank-node assertions, rewriting
    # it can change an explicit label. Follow those labels to the other spans.
    spans = module.spans if module else ()
    incident = defaultdict(list)
    for index, span in enumerate(spans):
        for triple in span.triples:
            for term in blank_terms(triple):
                incident[term].append(index)
    touched = {index for index, span in enumerate(spans) if span.triples & removed}
    pending = list(touched)
    seen_blanks = set()
    while pending:
        for triple in spans[pending.pop()].triples:
            for term in blank_terms(triple):
                if term not in seen_blanks:
                    for index in incident[term]:
                        if index not in touched:
                            touched.add(index)
                            pending.append(index)
                    seen_blanks.add(term)

    bom = "\ufeff".encode() if text.startswith("\ufeff") else b""
    output = [bom]
    preserved = [(0, 0, len(bom))] if bom else []
    old_offset = new_offset = len(bom)
    end = 0

    def copy_until(stop):
        nonlocal old_offset, new_offset
        data = source[end:stop].encode("utf-8")
        if data:
            preserved.append((old_offset, new_offset, len(data)))
            output.append(data)
            old_offset += len(data)
            new_offset += len(data)

    for index in sorted(touched):
        span = spans[index]
        kept = sorted(span.triples - removed, key=statement)
        start, stop = span.start, span.end
        if not kept and not span.comments:
            suffix = LINE_END.match(source, stop)
            before = source[end:start]
            indent = before.rsplit("\n", 1)[-1]
            if (suffix and not indent.strip(" \t")
                    and ("\n" in before or end == 0 or source[end - 1] == "\n")):
                start -= len(indent)
                stop = suffix.end()
        copy_until(start)
        replacement = "".join(comment + newline for comment in span.comments)
        replacement += "".join(map(emit, kept)).removesuffix(newline)
        data = replacement.encode("utf-8")
        output.append(data)
        new_offset += len(data)
        old_offset += len(source[start:stop].encode("utf-8"))
        end = stop
    copy_until(len(source))
    if added:
        final_byte = next((chunk[-1:] for chunk in reversed(output) if chunk), b"")
        if final_byte and final_byte != b"\n":
            output.append(newline.encode())
        for key, count in added:
            for _ in range(count):
                # Repeated components need distinct blank-node identities.
                offset = len(labels)
                for triple in sorted(history_graph(key), key=statement):
                    scoped = tuple(BNode(f"addition{offset}_{term}") if isinstance(term, BNode) else term
                                   for term in triple)
                    output.append(emit(scoped).encode("utf-8"))
    return b"".join(output), preserved


def _lines(raw):
    if not raw:
        return []
    parts = raw.split(b"\n")
    lines = [line + b"\n" for line in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    return lines


def _anchored_opcodes(left, right, preserved):
    """Use renderer-proven unchanged byte runs as line anchors."""
    left_offsets = list(accumulate(map(len, left), initial=0))
    right_offsets = list(accumulate(map(len, right), initial=0))
    a = c = 0
    opcodes = []
    for old, new, length in preserved:
        i = bisect_left(left_offsets, old)
        j = bisect_left(right_offsets, new)
        if left_offsets[i] - old != right_offsets[j] - new:
            # Only one side started at a line boundary. Start on the
            # line after the first newline in the shared bytes.
            if left_offsets[i] == old:
                i = min(i + 1, len(left))
            else:
                j = min(j + 1, len(right))
        if left_offsets[i] - old != right_offsets[j] - new:
            continue
        count = min(bisect_right(left_offsets, old + length) - i - 1,
                    bisect_right(right_offsets, new + length) - j - 1)
        if count <= 0:
            continue
        if a != i or c != j:
            opcodes.append(("replace", a, i, c, j))
        opcodes.append(("equal", i, i + count, j, j + count))
        a, c = i + count, j + count
    if a != len(left) or c != len(right):
        opcodes.append(("replace", a, len(left), c, len(right)))
    return opcodes


class _AnchoredDiff(SequenceMatcher):
    def __init__(self, opcodes):
        self._anchored_opcodes = opcodes

    def get_opcodes(self):
        return list(self._anchored_opcodes)


def _git_diff(path, old, new, preserved=()):
    filename = path.encode("utf-8")
    output = [b"diff --git a/" + filename + b" b/" + filename + b"\n"]
    if old is None:
        output.append(b"new file mode 100644\n")
    if new is None:
        output.append(b"deleted file mode 100644\n")
    left = _lines(old or b"")
    right = _lines(new or b"")
    if not left and not right:
        return b"".join(output)
    output.extend((
        b"--- " + (b"/dev/null" if old is None else b"a/" + filename) + b"\n",
        b"+++ " + (b"/dev/null" if new is None else b"b/" + filename) + b"\n",
    ))
    # Use exact matching for short inputs and the renderer's known unchanged
    # spans for long inputs, where repeatedly matching lines is expensive.
    if len(left) * len(right) <= MAX_DIFF_WORK:
        groups = SequenceMatcher(None, left, right, autojunk=False).get_grouped_opcodes()
    else:
        groups = _AnchoredDiff(_anchored_opcodes(left, right, preserved)).get_grouped_opcodes()

    for group in groups:
        _, a, _, c, _ = group[0]
        _, _, b, _, d = group[-1]
        output.append(f"@@ -{a + (b > a)},{b - a} +{c + (d > c)},{d - c} @@\n".encode())
        for opcode, a, b, c, d in group:
            rows = [(b" ", left[a:b])] if opcode == "equal" else [(b"-", left[a:b]), (b"+", right[c:d])]
            for mark, lines in rows:
                for line in lines:
                    output.append(mark + line)
                    if not line.endswith(b"\n"):
                        output.append(b"\n\\ No newline at end of file\n")
    return b"".join(output)


def _counter_conflicts(base, local, remote, triples, owners):
    local_changes = _delta_slots(base, local, triples)
    remote_changes = _delta_slots(base, remote, triples)
    conflicts = set()
    for slot in local_changes.keys() & remote_changes.keys():
        if local_changes[slot] == remote_changes[slot]:
            continue
        keys = local_changes[slot].keys() | remote_changes[slot].keys()
        paths = (path for key in keys for path, _ in owners.get(key, ()))
        conflicts.add(_conflict("overlapping_changes", paths, (slot[0],)))
    return sorted(conflicts, key=lambda item: (item.paths, item.subjects, item.reason))


def _subjects(group):
    return (subject for subject, _ in _slots(group))


def _mapping(family, subject_modules):
    mapping = {} if subject_modules is None else dict(subject_modules)
    for subject, path in mapping.items():
        if not family.permits(path):
            raise ValueError(f"subject mapping is outside the declared ontology family: {path!r}")
        if not isinstance(subject, str) or not ABSOLUTE_IRI.fullmatch(subject):
            raise ValueError(f"subject mapping requires an absolute RDF IRI: {subject!r}")
    return {str(subject): path for subject, path in mapping.items()}


def plan_patch(
    family: str,
    base: Mapping[str, bytes],
    local: Mapping[str, bytes],
    remote: Graph,
    *,
    subject_modules: Mapping[str, str] | None = None,
) -> PatchPlan:
    """Plan a deterministic patch against local bytes or report conflicts.

    Merge independent subject/predicate changes. Treat each connected blank-node
    component as one unit and preserve the multiplicity of isomorphic units.
    Give new subjects the configured path, then the reachable incoming module,
    then the family root. An added import without an owner goes in the root so
    the referenced module can be reached without inventing another assertion.
    """
    family = _Family(family)
    mapping = _mapping(family, subject_modules)
    _, base_modules = _read_snapshot(family, base)
    _, local_modules = _read_snapshot(family, local)
    base_units = _units({path: module.triples for path, module in base_modules.items()})
    local_units = _units({path: module.triples for path, module in local_modules.items()})
    remote_units = _remote_units(remote)
    before, current, requested = base_units.counts, local_units.counts, remote_units.counts
    if before == requested or current == requested:
        return PatchPlan()

    triples = base_units.triples | local_units.triples | remote_units.triples
    owners = dict(base_units.owners)
    owners.update(local_units.owners)
    conflicts = _counter_conflicts(before, current, requested, triples, owners)
    if conflicts:
        return PatchPlan(conflicts=tuple(conflicts))

    merged = current.copy()
    for key in before.keys() | requested.keys():
        if current[key] == before[key]:
            merged[key] = requested[key]
    merged = +merged
    return _place_patch(family, base, local, local_modules, local_units, triples, merged, mapping)


def _place_patch(family, base, local, local_modules, local_units, triples, merged, mapping):
    current = local_units.counts
    removed = defaultdict(set)
    added = defaultdict(list)
    imports = defaultdict(set)
    owners = _path_owners(local_units)
    anonymous_owners = set()

    def fail(reason, paths, group):
        return PatchPlan(conflicts=(_conflict(reason, paths, _subjects(group)),))

    for key, count in sorted((current - merged).items()):
        occurrences = local_units.owners[key]
        # A ground triple is a set member even when asserted several times.
        if count < current[key]:
            return fail("ambiguous_blank_node_removal", (path for path, _ in occurrences), triples[key])
        for path, group in occurrences:
            removed[path].update(group)
            if _slots(group) == {("", "")}:
                anonymous_owners.add(path)

    for path, module in local_modules.items():
        imports[path].update(
            family.import_path(obj) for subject, predicate, obj in module.triples
            if predicate == OWL.imports and (subject, predicate, obj) not in removed[path]
        )

    deferred = []
    for key, count in sorted((merged - current).items()):
        group = triples[key]
        targets = [family.import_path(obj) for _, predicate, obj in group if predicate == OWL.imports]
        if not targets:
            deferred.append((key, count))
            continue
        if None in targets:
            return fail("invalid_ontology_import", (family.root,), group)
        path, conflicts = _place(group, owners, mapping, None, family.root, anonymous_owners)
        if conflicts:
            return fail("ambiguous_module_owner", conflicts, group)
        imports[path].update(targets)
        added[path].append((key, count))

    reachable = _reachable(family, imports)
    incoming = family.prefix + "incoming.ttl"
    fallback = incoming if incoming in reachable else family.root
    for key, count in deferred:
        group = triples[key]
        path, conflicts = _place(group, owners, mapping, reachable, fallback, anonymous_owners)
        if conflicts:
            return fail("ambiguous_module_owner", conflicts, group)
        added[path].append((key, count))

    # A new import may reach an existing but previously unused local file.
    # Its source is outside the accepted closure, so leave it for review.
    occupied = reachable & (local.keys() - local_modules.keys())
    visible_paths = {}
    for path in sorted(reachable | local.keys()):
        alias = visible_paths.setdefault(path.lower(), path)
        if alias != path:
            occupied.update((alias, path))
    if occupied:
        return PatchPlan(conflicts=(_conflict("occupied_module_path", occupied, ()),))

    result = dict(local)
    detached = []
    for path in sorted(local_modules.keys() - reachable):
        module = local_modules[path]
        if added[path]:
            return fail("module_would_be_unreachable", (path,), module.triples)
        if set(module.triples) - removed[path]:
            # Leave a detached file intact when its surviving triples still
            # occur elsewhere. Readback below checks that no assertion is lost.
            detached.append(path)
        elif local[path] != base.get(path):
            return fail("locally_changed_module_removal", (path,), module.triples)
        else:
            del result[path]

    preserved = {}
    for path in sorted(reachable):
        if removed[path] or added[path] or path not in local:
            result[path], preserved[path] = _render(local_modules.get(path), removed[path], sorted(added[path]))

    # Reparse the exact proposed bytes with the publisher's resolver. This also
    # checks that lexical forms, import topology and blank-node scope survived.
    try:
        _, proposed = _read_snapshot(family, result)
    except OntologyError as error:
        return PatchPlan(conflicts=(_conflict("unrepresentable_graph", (error.report["path"],), ()),))
    actual = _units({path: module.triples for path, module in proposed.items()}).counts
    changed = tuple(sorted(path for path in local.keys() | result.keys() if local.get(path) != result.get(path)))
    if actual != merged:
        subjects = (subject for key in (actual - merged) | (merged - actual)
                    for subject in _subjects(triples.get(key, ())))
        return PatchPlan(conflicts=(_conflict("unrepresentable_graph", (*changed, *detached), subjects),))
    return PatchPlan(b"".join(_git_diff(path, local.get(path), result.get(path), preserved.get(path, ()))
                              for path in changed),
                     changed_paths=changed)
