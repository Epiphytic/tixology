#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["rdflib==7.4.0"]
# ///
"""Publish the reviewed repository graphs and verify their signed SHA-256 commitments."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from rdflib import BNode, Graph, Literal, URIRef
from rdflib.compare import to_canonical_graph
from rdflib.exceptions import ParserError
from rdflib.plugins.parsers.notation3 import BadSyntax

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "integrations/agent-turn/scripts"))
from repository_ontology import (
    graph_bytes, history_graph, local_git_environment, read_ontology, read_tree_file, statement,
)


HISTORY = "/history/repository/"
REPOSITORY_SPEC = "/spec/repository/"
HISTORY_V1 = "urn:tixology:repository-history:v1:"
MANIFEST = URIRef(HISTORY_V1 + "manifest")
DESCRIPTOR = URIRef(HISTORY_V1 + "descriptor")
MAX_SHARDS = 64
HISTORY_BUCKETS = 16
MAX_RAW_BYTES = 64 * 1024 * 1024
COMMIT_SHA = re.compile(r"[0-9a-f]{40}")
MAIN_REF = "refs/heads/main"
SHA256 = re.compile(r"[0-9a-f]{64}")


VALIDATION_LIMIT = b"request outcome unknown: staged RDF validation advance limit reached"
VALIDATION_LIMIT_DIAGNOSTICS = {prefix + VALIDATION_LIMIT for prefix in (b"tix: ", b"tixology: ")}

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


def decode_history_manifest(source, manifest):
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

    return total, graph_sha, shards


def reconstruct(source, manifest, export, *, parse=history_graph):
    total, graph_sha, shards = decode_history_manifest(source, manifest)
    complete = Graph()
    verified = {}
    for index, (sha, count) in enumerate(shards):
        if sha not in verified:
            read = export(shard_source(sha))
            if read is None:
                raise ValueError("history snapshot incomplete for this identity: missing shard")
            graph = parse(read)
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


class HistoryShardLimit(ValueError):
    pass


def pack_shard_groups(groups, fits, limit=MAX_SHARDS):
    # Use complete blank-node components as the indivisible packing unit.
    if limit < 1:
        raise HistoryShardLimit("history snapshot exceeds the shard limit")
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
        if len(shards) + len(pending) > limit:
            raise HistoryShardLimit("history snapshot exceeds the shard limit")
    return shards


def pack_shards(graph, fits):
    return pack_shard_groups(sorted(components(graph), key=graph_bytes), fits)


def pack_incremental_history(graph, fits):
    # Stable buckets keep unrelated shards byte-identical between commits.
    # Sort blank components by canonical content, rather than parser labels.
    buckets = [[] for _ in range(HISTORY_BUCKETS)]
    for group in components(graph):
        if len(group) == 1 and not any(blank_terms(group[0])):
            raw = statement(group[0])
        else:
            component = Graph()
            for triple in group:
                component.add(triple)
            raw = canonical_graph_bytes(component)
        bucket = hashlib.sha256(raw).digest()[0] % HISTORY_BUCKETS
        buckets[bucket].append((raw, group))

    shards = []
    for bucket in buckets:
        if bucket:
            groups = [group for _, group in sorted(bucket, key=lambda item: item[0])]
            try:
                shards.extend(pack_shard_groups(groups, fits, MAX_SHARDS - len(shards)))
            except HistoryShardLimit:
                # Keep the bounded legacy packing when the buckets need too many shards.
                return pack_shards(graph, fits)
    return shards


def publish_history(raw, source, publisher):
    from repository_ontology_transport import MAX_HISTORY_MANIFEST_BYTES, SignedHistory

    if len(raw) > MAX_RAW_BYTES:
        raise ValueError("history snapshot exceeds the raw input limit")
    history = SignedHistory(publisher.request, source)
    direct, manifest = history.bindings()
    if direct is not None or (manifest is None and publisher.fits(source, raw)):
        packed = publisher.prepare(HISTORY, source, raw)
        result = publisher.reconcile(HISTORY, source, raw, before=direct, packed=packed)
        direct, _ = history.bindings()
        if direct is None or direct.sha256 != packed.sha256:
            raise ValueError("signed checksum of direct history differs from the publication plan")
        return result

    expected = history_graph(raw)
    if not expected:
        raise ValueError("empty history snapshot does not fit the direct publication limits")

    shards = pack_incremental_history(expected, publisher.fits)
    original = canonical_graph_bytes(expected)
    descriptor = json.dumps([source, len(expected), digest(original), [[sha, count] for sha, _, count in shards]],
                            separators=(",", ":"))
    data = statement((MANIFEST, DESCRIPTOR, Literal(descriptor)))
    binding = manifest_source(source)
    if len(data) > MAX_HISTORY_MANIFEST_BYTES or not publisher.fits(binding, data):
        raise ValueError("history manifest does not fit the publication limits")
    members = {shard_source(sha): part for sha, part, _ in shards}
    if reconstruct(source, data, members.get) != original:
        raise ValueError("planned history snapshot does not match the reviewed graph")
    packed_manifest = publisher.prepare(HISTORY, binding, data)

    if manifest is not None and manifest.sha256 != packed_manifest.sha256:
        # Existing v1 manifests are immutable, including their shard layout.
        # Verify their signed reconstruction against the reviewed graph.
        committed = history.check()
        if committed.manifest is None or history.download(committed) != original:
            raise ValueError("immutable history snapshot differs from the publication plan")
        return "verified"

    planned = {name: publisher.prepare(HISTORY, name, part) for name, part in members.items()}
    result = "verified"
    if manifest is None:
        for name, part in members.items():
            publisher.reconcile(HISTORY, name, part, packed=planned[name])
        if history.bindings()[0] is not None:
            raise ValueError("direct history source appeared before manifest publication")
        result = publisher.reconcile(HISTORY, binding, data, packed=packed_manifest)

    committed = history.check(data, manifest_preflight=packed_manifest)
    if (committed.manifest is None
            or any(planned[proof.source].sha256 != proof.sha256 for proof in committed.members[1:])):
        raise ValueError("immutable history shard checksum differs from the publication plan")
    return result


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args], text=True).strip()


def require_current_main(repo, revision):
    advertised = git(repo, "ls-remote", "--exit-code", "origin", MAIN_REF)
    if advertised.split() != [revision, MAIN_REF]:
        raise ValueError("origin/main changed; retry at its current revision")


def advertised_main(git_output):
    advertised = git_output("ls-remote", "--exit-code", "origin", MAIN_REF)
    revision, separator, ref = advertised.decode("ascii").partition("\t")
    if not separator or ref != MAIN_REF + "\n" or not COMMIT_SHA.fullmatch(revision):
        raise ValueError("origin/main advertisement is ambiguous")
    return revision


def require_complete_ancestry(git_output):
    overrides = {
        "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_DIR",
        "GIT_GRAFT_FILE", "GIT_NAMESPACE", "GIT_OBJECT_DIRECTORY",
        "GIT_REPLACE_REF_BASE", "GIT_SHALLOW_FILE",
    }
    if overrides.intersection(os.environ) or any(
        key == "GIT_CONFIG" or key.startswith("GIT_CONFIG_") for key in os.environ
    ):
        raise ValueError("backfill requires ancestry without Git environment overrides")
    if git_output("rev-parse", "--is-shallow-repository") != b"false\n":
        raise ValueError("backfill requires a complete ancestry without shallow history")
    for name in ("info/grafts", "objects/info/alternates"):
        location = git_output("rev-parse", "--path-format=absolute", "--git-path", name)
        path = Path(os.fsdecode(location.removesuffix(b"\n")))
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        raise ValueError(f"backfill requires ancestry without {name}")
    if git_output("for-each-ref", "--count=1", "refs/replace/"):
        raise ValueError("backfill requires ancestry without replacement refs")


def pin_backfill_main(git_output, revision):
    require_complete_ancestry(git_output)
    tip = advertised_main(git_output)
    if git_output("cat-file", "-t", tip) != b"commit\n":
        raise ValueError("advertised origin/main object is not a commit")
    ancestry = git_output("rev-list", "--first-parent", tip).decode("ascii").splitlines()
    if not ancestry or ancestry[0] != tip or revision not in ancestry[1:]:
        raise ValueError("backfill commit must be a strict first-parent ancestor of origin/main")

    def verify():
        require_complete_ancestry(git_output)
        if advertised_main(git_output) != tip:
            raise ValueError("origin/main changed during history backfill; retry from verified ancestry")

    return verify


def export_source(cli, destination, source):
    selector = json.dumps(dict(mode="import", destination=destination, source=source)).encode()
    read = subprocess.run([*cli, "export", "turtle", "-"], input=selector, capture_output=True)
    if read.returncode == 0:
        return read.stdout
    if b"HTTP 404" in read.stderr and b'"error":"graph not found"' in read.stderr:
        return None
    sys.stderr.buffer.write(read.stderr)
    read.check_returncode()


class SignedPublication:
    def __init__(self, cli, revision, verify_revision):
        from repository_ontology_transport import SignedRequest

        self.cli = cli
        self.revision = revision
        self.verify_revision = verify_revision
        self.signed_request = SignedRequest(cli)
        self.capabilities = None

    def request(self, method, route, body=None):
        if (method, route) == ("GET", "/imports/rdf-stage"):
            if self.capabilities is None:
                self.capabilities = self.signed_request(method, route)
            return self.capabilities
        return self.signed_request(method, route, body)

    def command(self, destination, source):
        return [*self.cli, "import", "turtle", destination, source, "-"]

    def prepare(self, destination, source, raw, *, allow_overflow=False):
        from repository_ontology_transport import preflight

        return preflight(self.command(destination, source), raw, allow_overflow=allow_overflow)

    def fits(self, source, raw):
        if len(raw) > MAX_RAW_BYTES:
            return False
        caps = self.request("GET", "/imports/rdf-stage")
        if caps.get("protocol") != "rdf-stage-v1":
            raise ValueError("repository history publication requires rdf-stage-v1")
        keys = ("max_parts", "max_bytes", "max_statements", "max_part_bytes")
        limits = [caps.get(key) for key in keys] + [caps.get("manifest_wire", {}).get("max_begin_body_bytes")]
        if any(type(limit) is not int or limit < 1 for limit in limits):
            raise ValueError("invalid rdf-stage-v1 publication limits")
        # Raising service limits must not change an immutable v1 history
        # snapshot's shard boundaries and invalidate its signed descriptor.
        limits[1] = min(limits[1], 2 * 1024**2)
        limits[2] = min(limits[2], 8192)
        packed = self.prepare(HISTORY, source, raw, allow_overflow=True)
        if packed is None:
            return False
        parts = packed.sizes
        envelope = json.dumps(dict(destination=HISTORY, source=source, policy="conflict_on_change",
                                   operation=self.revision, expected_version=2**63 - 1, manifest=packed.manifest),
                              separators=(",", ":")).encode()
        required = (len(parts), sum(size for size, _ in parts), sum(count for _, count in parts),
                    max((size for size, _ in parts), default=0), len(envelope))
        return all(size <= limit for size, limit in zip(required, limits))

    def reconcile(self, destination, source, raw, *, before=None, packed=None):
        from repository_ontology_transport import SignedSource, SourceNotFound

        signed = SignedSource(self.request, destination, source)

        def check():
            try:
                return signed.check()
            except SourceNotFound:
                return None

        expected = (packed or self.prepare(destination, source, raw)).sha256
        before = before or check()
        if before is not None and before.sha256 == expected:
            return "verified"
        if (before is not None and (destination, source) == (REPOSITORY_SPEC, "vocabulary")
                and len(before.parts) == 1):
            # Inline imports stored sorted N-Triples. A staged import skips
            # an equal graph, so verify that representation before writing.
            legacy_part = digest(graph_bytes(history_graph(raw)))
            if before.parts == (legacy_part,):
                return "verified"
        immutable = destination == HISTORY
        if before is not None and immutable:
            raise ValueError(f"immutable history source {source} has a different checksum")

        version = 0 if before is None else before.version
        self.verify_revision()
        policy = "conflict_on_change" if immutable else "trust_import"
        operation = self.revision if immutable else f"{self.revision}-{version}"
        command = [*self.command(destination, source), "--policy", policy, "--operation", operation,
                   "--expected-version", str(version)]
        for attempt in range(2):
            try:
                result = subprocess.run(command, input=raw, stdout=subprocess.DEVNULL,
                                        stderr=subprocess.PIPE, check=True)
            except subprocess.CalledProcessError as error:
                if error.stderr:
                    sys.stderr.buffer.write(error.stderr)
                    sys.stderr.buffer.flush()
                after = check()
                if after is not None and after.version > version and after.sha256 == expected:
                    return "verified"
                if (attempt or error.returncode != 3
                        or (error.stderr or b"").strip() not in VALIDATION_LIMIT_DIAGNOSTICS
                        or version == 0 or before is None or after is None
                        or after.version != version or after.sha256 != before.sha256):
                    raise
                self.verify_revision()
            else:
                if result.stderr:
                    sys.stderr.buffer.write(result.stderr)
                    sys.stderr.buffer.flush()
                break
        after = check()
        if after is None or after.version <= version or after.sha256 != expected:
            raise ValueError(f"signed checksum of {source} does not match the reviewed packing "
                             "(different or legacy RDF representation)")
        return "published"


def signed_cli(args):
    cli = [args.tix, "--origin", args.origin, "--project", args.project]
    if args.profile:
        cli.extend(["--profile", args.profile])
    return cli


def check_capacity(publisher, source, raw):
    command = [*publisher.command(REPOSITORY_SPEC, source), "--check"]
    return json.loads(subprocess.check_output(command, input=raw))


def publish(args):
    repo = args.repo.resolve()
    backfill_revision = getattr(args, "backfill_history", None)
    backfill = backfill_revision is not None
    preview = getattr(args, "check", None)
    revision = preview if preview is not None else backfill_revision if backfill else args.revision
    if not COMMIT_SHA.fullmatch(revision):
        raise ValueError("use the full reviewed main commit")

    def git_output(*command):
        environment = local_git_environment()
        options = []
        if backfill:
            # Use commit objects for ancestry. Ignore grafts during object reads
            # even if a graft file appears after the explicit checks.
            options = ["-c", "core.commitGraph=false", "-c", "advice.graftFileDeprecated=false"]
            if command[0] in {"rev-list", "log"}:
                environment["GIT_GRAFT_FILE"] = os.devnull
        return subprocess.check_output(["git", "-C", repo, *options, *command], env=environment)

    if preview is not None:
        def verify_revision():
            raise ValueError("capacity checks cannot publish")
    elif backfill:
        verify_revision = pin_backfill_main(git_output, revision)
    else:
        def verify_revision():
            require_current_main(repo, revision)

        verify_revision()

    publisher = SignedPublication(signed_cli(args), revision, verify_revision)
    if git_output("cat-file", "-t", revision) != b"commit\n":
        raise ValueError("use the full reviewed main commit")
    families = ("history",) if backfill else ("history", "vocabulary", "specification")
    if preview is not None:
        families = ("vocabulary", "specification")
    graphs = {
        name: read_ontology(lambda path: read_tree_file(git_output, revision, path), name)
        for name in families
    }
    for name, ontology in graphs.items():
        raw = ontology.turtle()
        immutable = name == "history"
        destination = HISTORY if immutable else REPOSITORY_SPEC
        source = name
        if immutable:
            paths = [f":(top,literal){path}" for path in ontology.paths]
            last_change = git_output("log", "--first-parent", "-1", "--format=%H", revision,
                                     "--", *paths).decode().strip()
            if not COMMIT_SHA.fullmatch(last_change):
                raise ValueError("cannot determine repository history revision")
            prefix = last_change[:12]
            if backfill:
                matches = git_output("rev-parse", f"--disambiguate={prefix}").splitlines()
                if matches != [last_change.encode("ascii")]:
                    raise ValueError(f"ambiguous repository history source prefix: {prefix}")
            source = f"history-{prefix}"

        if preview is not None:
            result = check_capacity(publisher, source, raw)
        elif immutable:
            result = publish_history(raw, source, publisher)
        else:
            result = publisher.reconcile(destination, source, raw)
        if backfill:
            verify_revision()
        print(json.dumps(dict(revision=revision, source=source, destination=destination, result=result,
                              git_file_sha256=digest(ontology.root), graph_input_sha256=digest(raw),
                              git_files=ontology.paths)), flush=True)
    if not backfill and preview is None:
        verify_revision()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--check", metavar="FULL_SHA",
                        help="measure vocabulary and specification including imports without publishing")
    action.add_argument("--revision", help="publish the reviewed main commit")
    action.add_argument("--backfill-history", metavar="FULL_SHA",
                        help="recover an immutable history snapshot from an earlier main commit")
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
