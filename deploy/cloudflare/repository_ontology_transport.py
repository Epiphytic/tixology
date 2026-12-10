"""Read and verify revision-bound RDF parts with the signed Tix client."""

from dataclasses import dataclass
from hashlib import sha256
import json
import re
import struct
import subprocess
import sys

from publish_ontology import (
    HISTORY, MAX_RAW_BYTES, decode_history_manifest, manifest_source, reconstruct, shard_source, valid_sha,
)
from repository_ontology_sync import checked_committed_graph


PROFILE = "tix-rdf-committed-parts-v1"
HISTORY_PROFILE = "tixology-repository-history-proofs-v1"
STAGE_ROUTE = "/imports/rdf-stage"
CHECKSUM_ROUTE = STAGE_ROUTE + "/checksum"
PART_ROUTE = CHECKSUM_ROUTE + "/part"
MAX_PARTS = 1280
MAX_VERSION = 2**63 - 1
MAX_HISTORY_MANIFEST_BYTES = 16 * 1024
PACK_LIMIT = re.compile(rb"(?m)^tix: (?:Turtle document exceeds \d+ distinct blank nodes|"
                        rb"RDF packing v1 exceeds \d+ parts|"
                        rb"RDF emitted statement \d+ exceeds \d+ encoded bytes)$")


class SourceNotFound(ValueError):
    """A signed lookup did not expose this source to the caller."""


def committed_parts_sha(parts):
    wire = b"TIXRDFCP1" + len(parts).to_bytes(4, "big")
    return sha256(wire + b"".join(bytes.fromhex(part) for part in parts)).hexdigest()


@dataclass(frozen=True)
class Preflight:
    manifest: str
    sizes: tuple[tuple[int, int], ...]
    sha256: str
    raw_sha256: str


def preflight(command, raw, *, allow_overflow=False):
    packed = subprocess.run([*command, "--preflight"], input=raw, capture_output=True)
    if packed.returncode:
        if allow_overflow and packed.returncode == 2 and PACK_LIMIT.search(packed.stderr):
            return None
        sys.stderr.buffer.write(packed.stderr)
        packed.check_returncode()
    result = json.loads(packed.stdout)
    raw_sha = sha256(raw).hexdigest()
    if not isinstance(result, dict) or result.get("raw_sha256") != raw_sha:
        raise ValueError("CLI preflight did not identify the requested ontology bytes")
    encoded = result.get("manifest")
    if not isinstance(encoded, str) or len(encoded) > 2 * (16 + 40 * MAX_PARTS):
        raise ValueError("invalid staged RDF preflight manifest")
    wire = bytes.fromhex(encoded)
    if len(wire) < 16 or wire[:12] != b"TIXRDF11\0\0\0\0":
        raise ValueError("invalid staged RDF preflight manifest")
    count = struct.unpack_from(">I", wire, 12)[0]
    if count > MAX_PARTS or len(wire) != 16 + 40 * count:
        raise ValueError("invalid staged RDF preflight part count")
    offsets = range(16, len(wire), 40)
    sizes = tuple(struct.unpack_from(">II", wire, offset) for offset in offsets)
    if any(not (0 < size <= 49152 and 0 < statements <= 256) for size, statements in sizes):
        raise ValueError("invalid staged RDF preflight parts")
    parts = [wire[offset + 8:offset + 40].hex() for offset in offsets]
    return Preflight(encoded, sizes, committed_parts_sha(parts), raw_sha)


class SignedRequest:
    def __init__(self, cli):
        self.cli = cli

    def __call__(self, method, route, body=None):
        command = [*self.cli, "request", method, route]
        data = None
        if body is not None:
            command.extend(("--json", "-"))
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        result = subprocess.run(command, input=data, capture_output=True)
        if (result.returncode and route == CHECKSUM_ROUTE
                and b"HTTP 404" in result.stderr):
            raise SourceNotFound("committed RDF source not found or not visible")
        if result.returncode:
            sys_error = result.stderr.decode("utf-8", errors="replace").strip()
            raise ValueError(sys_error or "signed Tix request failed")
        return json.loads(result.stdout)


@dataclass(frozen=True)
class CommittedSource:
    destination: str
    source: str
    version: int
    sha256: str
    parts: tuple[str, ...]


class SignedSource:
    profile = PROFILE

    def __init__(self, request, destination, source):
        self.request = request
        self.selector = {"destination": destination, "source": source}
        self.negotiated = False

    def check(self, version=None):
        if version is not None and (type(version) is not int or not 1 <= version <= MAX_VERSION):
            raise ValueError("invalid requested RDF source version")
        if not self.negotiated:
            capabilities = self.request("GET", STAGE_ROUTE)
            capability = capabilities.get("source_checksum") if isinstance(capabilities, dict) else None
            if (not isinstance(capability, dict) or capability.get("profile") != PROFILE
                    or capability.get("scope") != "whole-project-read"
                    or capability.get("route") != CHECKSUM_ROUTE or capability.get("part_route") != PART_ROUTE):
                raise ValueError("server does not advertise the committed RDF checksum profile")
            self.negotiated = True
        selector = dict(self.selector)
        if version is not None:
            selector["version"] = version
        result = self.request("POST", CHECKSUM_ROUTE, selector)
        if (not isinstance(result, dict) or any(result.get(key) != value for key, value in selector.items())
                or type(result.get("version")) is not int or not 1 <= result["version"] <= MAX_VERSION
                or result.get("profile") != PROFILE):
            raise ValueError("committed RDF checksum binding mismatch")
        if result.get("state") != "verified":
            raise ValueError("committed RDF revision is unverified")
        parts = result.get("parts")
        if (not isinstance(parts, list) or len(parts) > MAX_PARTS
                or not all(valid_sha(part) for part in parts) or not valid_sha(result.get("sha256"))):
            raise ValueError("invalid committed RDF parts")
        actual = committed_parts_sha(parts)
        if result["sha256"] != actual:
            raise ValueError("committed RDF checksum commitment mismatch")
        return CommittedSource(result["destination"], result["source"], result["version"],
                               actual, tuple(parts))

    def download(self, proof, cached=None, limit=MAX_RAW_BYTES):
        if (proof.destination, proof.source) != (self.selector["destination"], self.selector["source"]):
            raise ValueError("committed RDF proof belongs to a different binding")
        cache = {} if cached is None else dict(cached)
        chunks = []
        size = 0
        for index, digest in enumerate(proof.parts):
            raw = cache.get(digest)
            if raw is None:
                selector = {**self.selector, "version": proof.version, "part": index}
                result = self.request("POST", PART_ROUTE, selector)
                if (not isinstance(result, dict)
                        or any(result.get(key) != value for key, value in selector.items())
                        or type(result.get("version")) is not int or type(result.get("part")) is not int
                        or result.get("sha256") != digest or not isinstance(result.get("turtle"), str)):
                    raise ValueError("committed RDF part binding mismatch")
                raw = result["turtle"].encode("utf-8")
            if not isinstance(raw, bytes) or sha256(raw).hexdigest() != digest:
                raise ValueError("committed RDF part digest mismatch")
            size += len(raw)
            if size > limit:
                raise ValueError("committed RDF payload exceeds the repository size limit")
            cache[digest] = raw
            chunks.append(raw)
        return b"".join(chunks)


@dataclass(frozen=True)
class CommittedHistory:
    version: int
    sha256: str
    members: tuple[CommittedSource, ...]
    manifest: bytes | None


class SignedHistory:
    """Verify the existing immutable direct or manifest-and-shard layout."""

    profile = HISTORY_PROFILE

    def __init__(self, request, source):
        self.request = request
        self.source = source
        self.capabilities = None

    def _request(self, method, route, body=None):
        if method == "GET" and route == STAGE_ROUTE:
            if self.capabilities is None:
                self.capabilities = self.request(method, route)
            return self.capabilities
        return self.request(method, route, body)

    def _available(self, name):
        try:
            return SignedSource(self._request, HISTORY, name).check()
        except SourceNotFound:
            return None

    def bindings(self):
        direct = self._available(self.source)
        manifest = self._available(manifest_source(self.source))
        if direct is not None and manifest is not None:
            raise ValueError("both direct and manifest history sources exist")
        return direct, manifest

    def check(self, known_manifest=None, *, manifest_preflight=None):
        direct, manifest = self.bindings()
        if direct is not None:
            members, raw = [direct], None
        else:
            if manifest is None:
                raise SourceNotFound("history snapshot not found or not visible")
            if len(manifest.parts) != 1:
                raise ValueError("invalid history manifest transport")
            if manifest_preflight is not None:
                if (not known_manifest or len(known_manifest) > MAX_HISTORY_MANIFEST_BYTES
                        or sha256(known_manifest).hexdigest() != manifest_preflight.raw_sha256
                        or manifest.sha256 != manifest_preflight.sha256):
                    raise ValueError("immutable history manifest checksum differs from the publication plan")
                raw = known_manifest
            else:
                stored = known_manifest or b""
                cached = {sha256(stored).hexdigest(): stored} if stored else None
                raw = SignedSource(self._request, HISTORY, manifest.source).download(
                    manifest, cached, limit=MAX_HISTORY_MANIFEST_BYTES)
            _, _, shards = decode_history_manifest(self.source, raw)
            members = [manifest]
            for digest, _ in shards:
                part = self._available(shard_source(digest))
                if part is None:
                    raise SourceNotFound("history snapshot incomplete for this identity: missing shard")
                members.append(part)
        wire = json.dumps([[proof.source, proof.version, proof.sha256] for proof in members],
                          separators=(",", ":")).encode("utf-8")
        combined = sha256(HISTORY_PROFILE.encode("ascii") + b"\n" + wire).hexdigest()
        return CommittedHistory(members[0].version, combined, tuple(members), raw)

    def download(self, proof):
        if proof.manifest is None:
            return SignedSource(self._request, HISTORY, self.source).download(proof.members[0])
        parts = {item.source: item for item in proof.members[1:]}
        remaining = MAX_RAW_BYTES

        def fetch(name):
            nonlocal remaining
            raw = SignedSource(self._request, HISTORY, name).download(parts[name], limit=remaining)
            remaining -= len(raw)
            return raw

        return reconstruct(self.source, proof.manifest, fetch, parse=checked_committed_graph)
