#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["rdflib==7.4.0"]
# ///
"""Synchronize committed repository ontology sources and plan reviewable pulls."""

import argparse
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import fcntl
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
from tempfile import NamedTemporaryFile

from rdflib.exceptions import ParserError
from rdflib.plugins.parsers.notation3 import BadSyntax

from publish_ontology import (
    HISTORY, canonical_graph_bytes, digest, read_ontology, require_current_main, signed_cli, valid_sha,
)
from repository_ontology_sync import (
    GRAPH_PROFILE, MANIFEST_PROFILE, PatchPlan, checked_committed_graph, local_git_environment,
    plan_patch, read_git_snapshot, read_worktree_snapshot, source_manifest,
)
from repository_ontology_transport import (
    MAX_HISTORY_MANIFEST_BYTES, MAX_PARTS, MAX_VERSION, SignedHistory, SignedRequest, SignedSource,
    committed_parts_sha,
)


AGREEMENT_PROFILE = "tixology-repository-sync-v1"
GIT_REVISION = re.compile(r"[0-9a-f]{40}")


@dataclass(frozen=True)
class Binding:
    origin: str
    project: str
    signer: str
    family: str
    destination: str
    source: str


class StagedPublisher:
    def __init__(self, repo, cli, binding):
        self.repo = repo
        self.command = [*cli, "import", "turtle", binding.destination, binding.source, "-"]

    def verify_revision(self, revision):
        require_current_main(self.repo, revision)

    def prepare(self, raw):
        packed = json.loads(subprocess.check_output([*self.command, "--preflight"], input=raw))
        if not isinstance(packed, dict) or packed.get("raw_sha256") != digest(raw):
            raise ValueError("CLI preflight did not identify the requested ontology bytes")
        wire = packed.get("manifest")
        if not isinstance(wire, str) or len(wire) > 2 * (16 + 40 * MAX_PARTS):
            raise ValueError("invalid staged RDF preflight manifest")
        manifest = bytes.fromhex(wire)
        if len(manifest) < 16 or manifest[:12] != b"TIXRDF11\0\0\0\0":
            raise ValueError("invalid staged RDF preflight manifest")
        count = struct.unpack_from(">I", manifest, 12)[0]
        if count > MAX_PARTS or len(manifest) != 16 + 40 * count:
            raise ValueError("invalid staged RDF preflight part count")
        return committed_parts_sha([manifest[start + 8:start + 40].hex()
                                    for start in range(16, len(manifest), 40)])

    def upload(self, raw, expected_version, operation):
        subprocess.run([*self.command, "--policy", "trust_import", "--operation", operation,
                        "--expected-version", str(expected_version)],
                       input=raw, stdout=subprocess.DEVNULL, check=True)


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True,
                                   env=local_git_environment()).strip()


@contextmanager
def lock_agreement(path):
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    descriptor = os.open(path.with_suffix(path.suffix + ".lock"),
                         os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "rb") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def write_agreement(path, record):
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(record, stream, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


class SyncSession:
    def __init__(self, repo, state, binding, source):
        self.repo = repo
        self.state = state
        self.binding = binding
        self.source = source

    @property
    def family(self):
        return self.binding.family

    def agreement(self):
        try:
            record = json.loads(self.state.read_text(encoding="utf-8"))
        except FileNotFoundError as error:
            raise ValueError("no agreed revision, adopt a matching Git commit first") from error
        if (not isinstance(record, dict) or record.get("binding") != asdict(self.binding)
                or record.get("profile") != AGREEMENT_PROFILE
                or record.get("graph_profile") != GRAPH_PROFILE
                or record.get("manifest_profile") != MANIFEST_PROFILE
                or record.get("transport_profile") != self.source.profile
                or not GIT_REVISION.fullmatch(str(record.get("git_revision")))
                or type(record.get("remote_version")) is not int
                or not 1 <= record["remote_version"] <= MAX_VERSION
                or not all(valid_sha(record.get(key)) for key in (
                    "manifest_sha256", "graph_sha256", "remote_sha256"))):
            raise ValueError("invalid agreement or a different repository sync binding")
        manifest = record.get("history_manifest")
        if manifest is not None and (self.family != "history" or not isinstance(manifest, str)
                                     or len(manifest.encode("utf-8")) > MAX_HISTORY_MANIFEST_BYTES):
            raise ValueError("invalid cached history manifest")
        return record

    def current(self, base=None):
        if self.family == "history":
            manifest = (base or {}).get("history_manifest", "") or ""
            return self.source.check(known_manifest=manifest.encode("utf-8"))
        return self.source.check()

    def download(self, proof):
        return checked_committed_graph(self.source.download(proof))

    def record(self, revision, manifest, proof):
        record = dict(
            profile=AGREEMENT_PROFILE, binding=asdict(self.binding), git_revision=revision,
            manifest_profile=manifest.manifest_profile, manifest_sha256=manifest.manifest_sha256,
            graph_profile=manifest.graph_profile, graph_sha256=manifest.graph_sha256,
            transport_profile=self.source.profile, remote_version=proof.version, remote_sha256=proof.sha256,
        )
        if self.family == "history" and proof.manifest is not None:
            record["history_manifest"] = proof.manifest.decode("utf-8")
        return record

    def adopt(self, revision):
        with lock_agreement(self.state):
            base = self.agreement() if self.state.exists() else None
            snapshot = read_git_snapshot(self.repo, revision, self.family)
            manifest = source_manifest(self.family, snapshot)
            proof = self.current(base)
            if digest(canonical_graph_bytes(self.download(proof))) != manifest.graph_sha256:
                raise ValueError("Git commit and Tix revision do not have the same agreed graph")
            record = self.record(revision, manifest, proof)
            write_agreement(self.state, record)
            return record

    def check(self):
        base = self.agreement()
        proof = self.current(base)
        manifest = source_manifest(self.family, read_worktree_snapshot(self.repo, self.family))
        return dict(
            git_revision=base["git_revision"],
            repository_changed=manifest.manifest_sha256 != base["manifest_sha256"],
            graph_changed=manifest.graph_sha256 != base["graph_sha256"],
            service_changed=proof.sha256 != base["remote_sha256"],
            service_version_changed=proof.version != base["remote_version"],
            source_version=proof.version,
            manifest_sha256=manifest.manifest_sha256,
            graph_sha256=manifest.graph_sha256,
            remote_sha256=proof.sha256,
        )

    def pull(self):
        base = self.agreement()
        proof = self.current(base)
        if proof.sha256 == base["remote_sha256"]:
            return PatchPlan()
        snapshot = read_git_snapshot(self.repo, base["git_revision"], self.family)
        manifest = source_manifest(self.family, snapshot)
        if (manifest.manifest_sha256, manifest.graph_sha256) != (base["manifest_sha256"], base["graph_sha256"]):
            raise ValueError("agreed Git source checksums do not match the recorded commit")
        local = read_worktree_snapshot(self.repo, self.family)
        return plan_patch(self.family, snapshot, local, self.download(proof))

    def push(self, revision, publisher):
        if self.family == "history":
            raise ValueError("publish an immutable history snapshot with publish_ontology.py --revision")
        with lock_agreement(self.state):
            base = self.agreement()
            snapshot = read_git_snapshot(self.repo, revision, self.family)
            ancestry = subprocess.run(
                ["git", "-C", str(self.repo), "merge-base", "--is-ancestor", base["git_revision"], revision],
                env=local_git_environment(), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            )
            if ancestry.returncode == 1:
                raise ValueError("the pushed commit does not contain the agreed Git revision")
            ancestry.check_returncode()
            publisher.verify_revision(revision)
            manifest = source_manifest(self.family, snapshot)
            proof = self.current()
            peer_changed = proof.sha256 != base["remote_sha256"]
            graph_changed = manifest.graph_sha256 != base["graph_sha256"]
            if peer_changed or graph_changed:
                raw = read_ontology(snapshot.__getitem__, self.family).turtle()
                expected = publisher.prepare(raw)
                if proof.sha256 != expected:
                    if peer_changed:
                        raise ValueError("Tix changed since the agreed revision; generate a pull patch first")
                    operation = digest(json.dumps(
                        [AGREEMENT_PROFILE, asdict(self.binding), proof.version, expected],
                        sort_keys=True, separators=(",", ":"),
                    ).encode("utf-8"))
                    publisher.verify_revision(revision)
                    publisher.upload(raw, proof.version, operation)
                    advanced = self.current()
                    if advanced.sha256 != expected or advanced.version <= proof.version:
                        raise ValueError("committed Tix upload differs from the verified preflight")
                    proof = advanced
            publisher.verify_revision(revision)
            record = self.record(revision, manifest, proof)
            write_agreement(self.state, record)
            return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("adopt", "check", "pull", "push"))
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--family", choices=("specification", "vocabulary", "history"), required=True)
    parser.add_argument("--source", help="override the Tix source, required for a named history snapshot")
    parser.add_argument("--revision", help="full Git commit for adopt or push, defaults to HEAD")
    parser.add_argument("--state", type=Path, help="override the agreement path in the Git directory")
    parser.add_argument("--origin", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--profile")
    parser.add_argument("--tix", default="tix")
    args = parser.parse_args(argv)
    try:
        if args.revision and args.action not in {"adopt", "push"}:
            raise ValueError("--revision applies to adopt or push")
        if args.family == "history" and not re.fullmatch(r"history-[0-9a-f]{7,40}", args.source or ""):
            raise ValueError("select a named history snapshot with --source")
        cli = signed_cli(args)
        signer = subprocess.check_output([*cli, "pubkey"], text=True).strip()
        if not valid_sha(signer):
            raise ValueError("unable to bind the agreement to a Tix signing identity")
        destination = HISTORY if args.family == "history" else "/spec/repository/"
        binding = Binding(args.origin, args.project, signer, args.family, destination, args.source or args.family)
        name = digest(json.dumps(asdict(binding), sort_keys=True).encode("utf-8"))
        state = args.state or Path(git(args.repo, "rev-parse", "--path-format=absolute", "--git-path",
                                      f"tixology/ontology-sync/{name}.json"))
        request = SignedRequest(cli)
        source = (SignedHistory(request, binding.source) if args.family == "history"
                  else SignedSource(request, destination, binding.source))
        session = SyncSession(args.repo, state, binding, source)
        if args.action in {"adopt", "push"}:
            revision = args.revision or git(args.repo, "rev-parse", "HEAD")
            record = (session.adopt(revision) if args.action == "adopt"
                      else session.push(revision, StagedPublisher(args.repo, cli, binding)))
            print(json.dumps(record, sort_keys=True))
        elif args.action == "check":
            print(json.dumps(session.check(), sort_keys=True))
        else:
            result = session.pull()
            if result.conflicts:
                print(json.dumps({"conflicts": [asdict(conflict) for conflict in result.conflicts]},
                                 sort_keys=True), file=sys.stderr)
                return 1
            sys.stdout.buffer.write(result.patch)
        return 0
    except (ValueError, OSError, BadSyntax, ParserError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Repository ontology sync failed: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
