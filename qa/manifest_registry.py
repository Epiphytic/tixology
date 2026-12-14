"""Exercise private signed manifest registries on disposable SQLite and workerd."""
import argparse
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from functools import partial
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from threading import Barrier
from time import monotonic
from unittest.mock import patch

from rdf_revision_index import OPERATOR, PROJECT, authorize, build_signer, project_db, signed_post
from run import native, suite_worker, worker

ORIGINS = ('https://registry-a.invalid', 'https://registry-b.invalid')
NAMESPACE = 'engineering/ci'
BRANCH = '/spec/registry/' + NAMESPACE + '/'
BINARY = b'fixture\x00\xff\n'


def key(number):
    return f'{number:064x}'


def public(signer, number):
    return subprocess.check_output([signer, 'pubkey'], env={'TIXOLOGY_SECRET_KEY': key(number)}, text=True).strip()


def describe(path, payload):
    return {'path': path, 'size': len(payload), 'sha256': sha256(payload).hexdigest()}


def package(signer, origin, publisher, content=BINARY, *, actor=2, **changes):
    manifest = dict(schema=1, origin=origin, publisher=publisher, namespace=NAMESPACE,
                    name='builder', version='1.0.0', kind='workflow', license='Apache-2.0',
                    payloads=[describe('bundle.bin', content)], dependencies=[], evidence=['c' * 64]) | changes
    envelope = subprocess.check_output([signer, 'sign-registry-manifest'], input=json.dumps(manifest),
                                       env={'TIXOLOGY_SECRET_KEY': key(actor)}, text=True).strip()
    return {'grant_id': 'publisher', 'envelope': envelope,
            'payloads': [{'path': 'bundle.bin', 'content': b64encode(content).decode()}]}


def join(origin, signer, registry):
    root = partial(signed_post, origin, signer)
    root('/bootstrap', {'recipient': OPERATOR}, status=201)
    root('/registry/configure', {'origin': registry})
    publisher, reader, outsider = (public(signer, actor) for actor in (2, 3, 4))
    for actor, identifier, branch, actions in (
        (publisher, 'publisher', BRANCH, ['write']),
        (reader, 'reader', BRANCH, ['read']),
        (outsider, 'peer', '/spec/registry/other/', ['read', 'write']),
    ):
        root('/grants', {'id': identifier, 'parent_id': 'root-spec', 'recipient': actor,
                         'branch': branch, 'actions': actions, 'delegable': False}, status=201)
    return root, publisher


def exercise(host, state, signer):
    state.mkdir(parents=True, exist_ok=True)

    def node(origin, registry):
        root, publisher = join(origin, signer, registry)
        return root, publisher, partial(root, secret=key(2)), partial(root, secret=key(3)), partial(root, secret=key(4))

    with host(state / 'independent-a') as first_origin, host(state / 'independent-b') as second_origin:
        root, publisher, writer, reader, outsider = node(first_origin, ORIGINS[0])
        other, _, other_writer, other_reader, _ = node(second_origin, ORIGINS[1])
        selection = dict(publisher=publisher, namespace=NAMESPACE, name='builder', version='1.0.0')
        authority = dict(grant_id='publisher', kind='workflow', enabled=True)
        payload = package(signer, ORIGINS[0], publisher)
        writer('/registry/publish', payload, status=403)
        writer('/registry/authority', authority, status=403)
        root('/registry/authority', authority)
        other('/registry/authority', authority)
        root('/registry/authority', authority | {'grant_id': 'peer'})
        forbidden_scope = package(signer, ORIGINS[0], public(signer, 4), actor=4) | {'grant_id': 'peer'}
        outsider('/registry/publish', forbidden_scope, status=403)
        outsider('/registry/publish', forbidden_scope | {'grant_id': 'publisher'}, status=403)
        root('/registry/configure', {'origin': ORIGINS[1]}, status=409)
        reader('/registry/read', selection, status=404)
        writer('/registry/publish', package(signer, ORIGINS[0], publisher, kind='policy'), status=403)
        other_writer('/registry/publish', payload, status=403)
        corrupted = payload | {'payloads': [{'path': 'bundle.bin', 'content': 'AAAA'}]}
        writer('/registry/publish', corrupted, status=400)
        writer('/registry/publish', payload | {'payloads': []}, status=400)
        forged = json.loads(payload['envelope'])
        signed = forged['signatures'][0]['sig']
        forged['signatures'][0]['sig'] = ('A' if signed[0] != 'A' else 'B') + signed[1:]
        writer('/registry/publish', payload | {'envelope': json.dumps(forged)}, status=400)
        reader('/registry/read', selection, status=404)
        started = monotonic()
        transport = authorize(signer, first_origin, 'POST', PROJECT + '/registry/publish',
                              json.dumps(payload).encode(), key(2))
        receipt = writer('/registry/publish', payload, authorization=transport)
        assert writer('/registry/publish', payload, authorization=transport) == receipt
        assert receipt['origin'] == ORIGINS[0] and receipt['publisher'] == publisher
        assert writer('/registry/publish', package(signer, ORIGINS[0], publisher)) == receipt
        assert writer('/registry/publish', payload) == receipt
        writer('/registry/publish', package(signer, ORIGINS[0], publisher, b'different'), status=409)
        writer('/registry/read', selection, status=403)
        denied = outsider('/registry/read', selection, status=403)
        assert outsider('/registry/read', selection | {'version': 'unpublished'}, status=403) == denied
        record = reader('/registry/read', selection)
        assert record['envelope'] == payload['envelope'] and record['receipt'] == receipt
        envelope_file = state / 'publication.dsse.json'
        envelope_file.write_text(record['envelope'])
        verify = [signer, 'verify-registry-manifest', publisher, ORIGINS[0], envelope_file]
        verified = json.loads(subprocess.check_output(verify, text=True, env={}))
        manifest_bytes = json.dumps(verified['manifest'], sort_keys=True, separators=(',', ':')).encode()
        assert verified['manifest_digest'] == sha256(manifest_bytes).hexdigest() == receipt['manifest_digest']
        bad_origin = verify.copy()
        bad_origin[3] = ORIGINS[1]
        assert subprocess.run(bad_origin, env={}, capture_output=True).returncode != 0
        lookup = selection | {'manifest_digest': receipt['manifest_digest'], 'path': 'bundle.bin'}
        assert reader('/registry/payload', lookup)['content'] == payload['payloads'][0]['content']
        reader('/registry/payload', lookup | {'manifest_digest': '0' * 64}, status=409)
        other_receipt = other_writer('/registry/publish', package(signer, ORIGINS[1], publisher))
        assert other_receipt['manifest_digest'] != receipt['manifest_digest']
        assert other_reader('/registry/read', selection)['receipt'] == other_receipt
        elapsed = monotonic() - started

        barrier = Barrier(2)
        def race(value):
            candidate = package(signer, ORIGINS[0], publisher, value, version='2.0.0')
            barrier.wait(timeout=8)
            response = writer('/registry/publish', candidate, status=(200, 409))
            return 409 if 'error' in response else 200

        with ThreadPoolExecutor(max_workers=2) as pool:
            assert sorted(pool.map(race, [b'A', b'B'])) == [200, 409]
        assert [item['version'] for item in reader('/registry/discover', {'namespace': NAMESPACE})['receipts']] == [
            '1.0.0', '2.0.0',
        ]
        outsider('/registry/discover', {'namespace': NAMESPACE}, status=403)

        root('/grants', {'id': 'publisher-parent', 'parent_id': 'root-spec', 'recipient': OPERATOR,
                         'branch': '/spec/registry/engineering/', 'actions': ['write'],
                         'delegable': True}, status=201)
        root('/grants', {'id': 'publisher-child', 'parent_id': 'publisher-parent', 'recipient': publisher,
                         'branch': BRANCH, 'actions': ['write'], 'delegable': False}, status=201)
        root('/registry/authority', authority | {'grant_id': 'publisher-child'})
        delegated = package(signer, ORIGINS[0], publisher, version='3.0.0') | {'grant_id': 'publisher-child'}
        delegated_receipt = writer('/registry/publish', delegated)
        root('/grants/publisher-parent/revoke', {})
        writer('/registry/publish', delegated, status=403)
        successor = package(signer, ORIGINS[0], publisher, version='3.0.1') | {'grant_id': 'publisher-child'}
        writer('/registry/publish', successor, status=403)
        assert reader('/registry/receipt', selection | {'version': '3.0.0'}) == delegated_receipt

        limit = package(signer, ORIGINS[0], publisher, b'x' * (32 * 1024), version='4.0.0')
        oversized = limit | {'payloads': [{'path': 'bundle.bin', 'content': b64encode(b'x' * 32769).decode()}]}
        writer('/registry/publish', oversized, status=400)
        check_limit = monotonic()
        limit_receipt = writer('/registry/publish', limit)
        for _ in range(9):
            assert writer('/registry/publish', limit) == limit_receipt
        boundary_elapsed = monotonic() - check_limit
        root('/registry/authority', authority | {'enabled': False})
        writer('/registry/publish', payload, status=403)
        assert reader('/registry/receipt', selection) == receipt
        revocation_key = selection | {'manifest_digest': receipt['manifest_digest']}
        writer('/registry/revoke', revocation_key, status=403)
        revoked = root('/registry/revoke', revocation_key)
        assert revoked == root('/registry/revoke', revocation_key)
        root('/registry/authority', authority)
        writer('/registry/publish', payload, status=410)
        writer('/registry/publish', package(signer, ORIGINS[0], publisher), status=410)
        discovered = reader('/registry/discover', {'namespace': NAMESPACE})['receipts']
        assert [item['version'] for item in discovered] == ['2.0.0', '3.0.0', '4.0.0']
        reader('/registry/read', selection, status=410)
        reader('/registry/payload', lookup, status=410)
        assert reader('/registry/receipt', selection) == receipt
        assert other_reader('/registry/read', selection)['receipt'] == other_receipt
    with closing(sqlite3.connect(project_db(state / 'independent-a'))) as db:
        for statement in ('DELETE FROM registry_manifests', 'UPDATE registry_manifests SET name = name',
                          'INSERT OR REPLACE INTO registry_manifests SELECT * FROM registry_manifests',
                          'UPDATE registry_manifests SET payloads = payloads', 'DELETE FROM registry_revocations',
                          'INSERT OR REPLACE INTO registry_revocations SELECT * FROM registry_revocations',
                          'INSERT OR REPLACE INTO registry_identity SELECT * FROM registry_identity'):
            try:
                db.execute(statement)
            except sqlite3.IntegrityError as error:
                assert 'immutable' in str(error), error
            else:
                raise AssertionError(statement)
    with host(state / 'independent-a') as restarted:
        assert signed_post(restarted, signer, '/registry/receipt', selection, secret=key(3)) == receipt
    print(f'signed publication/read/replay {elapsed * 1000:.1f} ms, '
          f'10 submissions of a 32 KiB bundle {boundary_elapsed * 1000:.1f} ms', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('host', choices=('native', 'workerd'))
    parser.add_argument('--native', type=Path)
    parser.add_argument('--worker-config', type=Path)
    parser.add_argument('--signer', type=Path)
    args = parser.parse_args()
    host = partial(native, executable=args.native.resolve() if args.native else None) if args.host == 'native' else (
        partial(worker, config=args.worker_config.resolve()) if args.worker_config else suite_worker())
    with TemporaryDirectory(prefix=f'tix-manifest-registry-{args.host}-') as temporary:
        state = Path(temporary).resolve()
        with patch.dict(os.environ, {'CLOUDFLARE_CF_FETCH_ENABLED': 'false',
                       'CLOUDFLARE_DEV_REGISTRY_PATH': str(state / 'registry'), 'npm_config_offline': 'true'}):
            for key in list(os.environ):
                if key.startswith('TIXOLOGY_'):
                    del os.environ[key]
            print(f'{args.host} registry:', flush=True)
            exercise(host, state, args.signer.resolve() if args.signer else build_signer())


if __name__ == '__main__':
    main()
