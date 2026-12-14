"""Publish an independently approved synthetic finding to a pinned loopback registry."""

from base64 import b64encode
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from composable_approval import MAX_ENVELOPE, canonical, digest, require_loopback
from finding_export import Correction, Destination, PublisherScope, SUBJECT, require, valid_digest, verify_export
from rdf_revision_index import PROJECT, signed_post

ORIGINAL_NAME = 'formatting-finding'


@dataclass(frozen=True)
class Consent:
    report_bytes: bytes = field(repr=False)
    policy_bytes: bytes = field(repr=False)
    artifact: bytes
    envelope: bytes = field(repr=False)
    expires_at: int
    correction: Correction | None = None


@dataclass(frozen=True)
class Exchange:
    """Out-of-band fixture mapping from a logical registry to its loopback service."""

    destination: Destination
    endpoint: str
    grant_id: str
    publisher: str

    def __post_init__(self):
        require_loopback(self.endpoint)
        require(isinstance(self.destination, Destination), 'invalid pinned finding destination')
        self.publisher_scope()

    def publisher_scope(self):
        return PublisherScope(self.publisher, self.grant_id)

    def _manifest(self, consent):
        artifact_digest = digest(consent.artifact)
        return {
            'schema': 1, 'origin': self.destination.origin, 'publisher': self.publisher,
            'namespace': self.destination.namespace, 'name': ORIGINAL_NAME, 'version': artifact_digest,
            'kind': 'optimization_finding', 'license': 'CC0-1.0', 'evidence': [],
            'dependencies': [asdict(consent.correction)] if consent.correction else [],
            'payloads': [{'path': SUBJECT, 'size': len(consent.artifact), 'sha256': artifact_digest}],
        }

    def _check_receipt(self, receipt, manifest):
        pins = {key: manifest[key] for key in ('origin', 'publisher', 'namespace', 'name', 'version', 'kind')}
        pins.update(manifest_digest=digest(canonical(manifest)), project=PROJECT.removeprefix('/projects/'),
                    grant_id=self.grant_id)
        require(isinstance(receipt, dict) and all(receipt.get(key) == value for key, value in pins.items())
                and receipt.get('format_version') == 1 and valid_digest(receipt.get('event_id'))
                and valid_digest(receipt.get('envelope_digest')), 'finding publication receipt does not match the pin')
        return receipt

    def publish(self, signer, publisher_secret, consent, *, now, original_source=None):
        """Send only the reviewed projection and publisher envelope. Recheck consent on every call."""
        verify_export(signer, report_bytes=consent.report_bytes, policy_bytes=consent.policy_bytes,
                      artifact=consent.artifact, envelope=consent.envelope, destination=self.destination,
                      expires_at=consent.expires_at, now=now, correction=consent.correction,
                      publisher_scope=self.publisher_scope())
        if consent.correction is not None:
            require(isinstance(original_source, OriginalSource), 'finding correction requires a trusted original source')
            original_source.verify(signer, consent.correction)
        manifest = self._manifest(consent)
        envelope = subprocess.run([signer, 'sign-registry-manifest'], input=canonical(manifest),
                                  env={'TIXOLOGY_SECRET_KEY': publisher_secret}, capture_output=True,
                                  timeout=10, check=True).stdout.decode().strip()
        body = {'grant_id': self.grant_id, 'envelope': envelope,
                'payloads': [{'path': SUBJECT, 'content': b64encode(consent.artifact).decode()}]}
        receipt = signed_post(self.endpoint, signer, '/registry/publish', body, secret=publisher_secret)
        return self._check_receipt(receipt, manifest)

    def readback(self, signer, reader_secret, consent):
        """Verify an existing receipt using separately scoped READ. This never submits a publication."""
        manifest = self._manifest(consent)
        selector = {key: manifest[key] for key in ('publisher', 'namespace', 'name', 'version')}
        receipt = signed_post(self.endpoint, signer, '/registry/receipt', selector, secret=reader_secret)
        return self._check_receipt(receipt, manifest)


@dataclass(frozen=True)
class OriginalSource:
    """Separate trust pin and scoped READ identity for an existing finding."""

    registry: Exchange
    reader_secret: str = field(repr=False)

    def verify(self, signer, reference):
        source = self.registry
        require(reference.origin == source.destination.origin
                and reference.namespace == source.destination.namespace
                and reference.publisher == source.publisher
                and reference.name == ORIGINAL_NAME, 'correction does not match the trusted original source')
        selector = {name: getattr(reference, name) for name in ('publisher', 'namespace', 'name', 'version')}
        record = signed_post(source.endpoint, signer, '/registry/read', selector, secret=self.reader_secret)
        envelope = record.get('envelope')
        require(isinstance(envelope, str) and len(envelope.encode()) <= MAX_ENVELOPE,
                'invalid original finding envelope')
        with TemporaryDirectory(prefix='tix-original-finding-') as temporary:
            path = Path(temporary) / 'manifest.dsse.json'
            path.write_text(envelope, encoding='utf-8')
            verified = subprocess.run([signer, 'verify-registry-manifest', source.publisher, reference.origin, path],
                                      env={}, capture_output=True, check=False, timeout=10)
        require(verified.returncode == 0, 'original finding manifest signature is invalid')
        signed = json.loads(verified.stdout)
        manifest = signed['manifest']
        expected = asdict(reference)
        expected.pop('manifest_digest')
        require(signed['manifest_digest'] == reference.manifest_digest
                and all(manifest.get(field) == value for field, value in expected.items())
                and manifest['kind'] == 'optimization_finding'
                and manifest['license'] == 'CC0-1.0'
                and manifest['dependencies'] == [] and manifest['evidence'] == []
                and len(manifest['payloads']) == 1 and manifest['payloads'][0]['path'] == SUBJECT
                and manifest['payloads'][0]['sha256'] == reference.version,
                'correction does not identify the signed original finding')
        receipt = source._check_receipt(record.get('receipt'), manifest)
        require(receipt['envelope_digest'] == digest(envelope.encode()), 'original manifest differs from its receipt')
