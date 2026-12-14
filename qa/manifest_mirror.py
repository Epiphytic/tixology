"""Rehearse signed and scoped replication across independent local registries."""
import argparse
from base64 import b64decode, b64encode
from contextlib import ExitStack, closing
from functools import partial
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic

from manifest_registry import BRANCH, NAMESPACE, describe, key, public
from rdf_revision_index import OPERATOR, PROJECT, authorize, build_signer, project_db, signed_post
from run import native, suite_worker, worker

ORIGINS = [f'https://mirror-{label}.invalid' for label in 'abcd']
AUTHORITY = '/registry/mirror/authority'
EXPORT = '/registry/mirror/export'
IMPORT = '/registry/mirror/import'
READ = '/registry/mirror/read'


def mirror_branch(direction, namespace=NAMESPACE):
    return f'/spec/registry-mirror/{direction}/{namespace}/'


def seed(host, signer, state, actor, origin, publisher_actor):
    endpoints = {'post': partial(signed_post, host, signer), 'origin': origin, 'actor': actor,
                 'publisher': public(signer, publisher_actor), 'publisher_actor': publisher_actor,
                 'endpoint': host}
    post = endpoints['post']
    post('/bootstrap', {'recipient': OPERATOR}, status=201)
    post('/registry/configure', {'origin': origin})
    grant(endpoints, signer, 'publisher', publisher_actor, 'write', BRANCH)
    post('/registry/authority', {'grant_id': 'publisher', 'kind': 'workflow', 'enabled': True})
    grant(endpoints, signer, 'reader', 3, 'read', mirror_branch('read'))
    grant(endpoints, signer, 'local-reader', 7, 'read', BRANCH)
    endpoints['state'] = state
    return endpoints


def grant(node, signer, name, actor, action, branch=BRANCH, *, delegable=False):
    return node['post']('/grants', {'id': name, 'parent_id': 'root-spec', 'recipient': public(signer, actor),
                                    'branch': branch, 'actions': [action] if isinstance(action, str) else action,
                                    'delegable': delegable}, status=201)


def rule(node, direction, peer, original, grant_id, *, namespace=NAMESPACE, kind='workflow', enabled=True, status=200):
    return node['post'](AUTHORITY, {
        'direction': direction, 'peer_origin': peer['origin'], 'origin': original['origin'],
        'namespace': namespace, 'publisher': original['publisher'], 'kind': kind,
        'grant_id': grant_id, 'enabled': enabled,
    }, status=status)


def signed_bundle(node, signer, name, version, data, namespace, kind):
    manifest = {
        'schema': 1, 'kind': kind, 'license': 'Apache-2.0', 'origin': node['origin'],
        'publisher': node['publisher'], 'namespace': namespace, 'name': name, 'version': version,
        'payloads': [describe('module.ttl', data)], 'dependencies': [], 'evidence': [],
    }
    envelope = subprocess.check_output([signer, 'sign-registry-manifest'], input=json.dumps(manifest).encode(),
                                       env={'TIXOLOGY_SECRET_KEY': key(node['publisher_actor'])},
                                       timeout=15).decode().strip()
    return {
        'object': {field: manifest[field] for field in ('origin', 'publisher', 'namespace', 'name', 'version', 'kind')}
                  | {'manifest_digest': sha256(json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode()).hexdigest()},
        'envelope': envelope, 'payloads': [{'path': 'module.ttl', 'content': b64encode(data).decode()}],
    }


def publish(node, signer, name='builder', version='1.0.0', data=b'module A', *, namespace=NAMESPACE,
            kind='workflow', grant_id='publisher'):
    bundle = signed_bundle(node, signer, name, version, data, namespace, kind)
    receipt = node['post']('/registry/publish', {'grant_id': grant_id, 'envelope': bundle['envelope'],
                           'payloads': bundle['payloads']}, secret=key(node['publisher_actor']))
    assert bundle['object']['manifest_digest'] == receipt['manifest_digest']
    return bundle['object']


def export(src, dest, object_pin, grant_id, status=200, actor=None):
    return src['post'](EXPORT, {'object': object_pin, 'target_origin': dest['origin'], 'grant_id': grant_id},
                       secret=key(dest['actor'] if actor is None else actor), status=status)


def accept(src, dest, bundle, grant_id, status=200, actor=None, authorization=None):
    return dest['post'](IMPORT, bundle | {'grant_id': grant_id},
                        secret=key(src['actor'] if actor is None else actor), status=status, authorization=authorization)


def exercise(host, state, signer):
    start = monotonic()
    with ExitStack() as running:
        nodes = []
        # One publisher is independently authorized at A and C. This makes
        # origin, rather than publisher or filename, distinguish their objects.
        for origin, actor, publisher in zip(ORIGINS[:3], (2, 5, 6), (12, 15, 12), strict=True):
            node_state = state / f'site-{actor}'
            endpoint = running.enter_context(host(node_state))
            nodes.append(seed(endpoint, signer, node_state, actor, origin, publisher))
        a, b, c = nodes
        grant(a, signer, 'out-b', b['actor'], 'read', mirror_branch('export'))
        grant(b, signer, 'in-a', a['actor'], 'write', mirror_branch('import'))
        grant(a, signer, 'ordinary-out', b['actor'], 'read')
        grant(a, signer, 'delegable-out', b['actor'], 'read', mirror_branch('export'), delegable=True)
        grant(a, signer, 'mixed-out', b['actor'], ['read', 'write'], mirror_branch('export'))
        grant(a, signer, 'prefix-out', b['actor'], 'read', mirror_branch('export', 'engineering'))
        grant(a, signer, 'publisher-private', a['publisher_actor'], 'write', '/spec/registry/engineering/private/')
        a['post']('/registry/authority', {'grant_id': 'publisher-private', 'kind': 'workflow', 'enabled': True})
        a['post']('/registry/authority', {'grant_id': 'publisher', 'kind': 'policy', 'enabled': True})
        selection = publish(a, signer, data=b'A' * (32 * 1024))
        private = publish(a, signer, namespace='engineering/private', grant_id='publisher-private')
        policy = publish(a, signer, name='settings', kind='policy')
        export(a, b, selection, 'out-b', status=403)
        rule(a, 'export', b, a, 'out-b', namespace='engineering/private', status=403)
        rule(a, 'import', b, a, 'out-b', status=403)
        for bad_grant in ('ordinary-out', 'delegable-out', 'mixed-out', 'prefix-out'):
            rule(a, 'export', b, a, bad_grant, status=403)
            a['post'](f'/grants/{bad_grant}/revoke', {})
        rule(a, 'export', b, a, 'out-b')
        a['post']('/registry/read', j1_key(selection), secret=key(b['actor']), status=403)
        a['post']('/grants', {'id': 'child-out', 'parent_id': 'out-b', 'recipient': public(signer, 8),
                            'branch': mirror_branch('export'), 'actions': ['read'], 'delegable': False},
                  secret=key(b['actor']), status=403)
        b['post']('/registry/authority', {'grant_id': 'in-a', 'kind': 'workflow', 'enabled': True}, status=403)
        b['post']('/registry/publish', {'grant_id': 'in-a', 'envelope': '{}', 'payloads': []},
                  secret=key(a['actor']), status=403)
        export(a, b, private, 'out-b', status=403)
        export(a, b, policy, 'out-b', status=403)
        export(a, b, selection, 'out-b', actor=4, status=403)
        export(a, b, selection, 'out-b', actor=c['actor'], status=403)
        export(a, b, selection | {'publisher': b['publisher']}, 'out-b', status=403)
        start_transfer = monotonic()
        route = export(a, b, selection, 'out-b')
        export_ms = (monotonic() - start_transfer) * 1000
        assert route['route'] == [a['origin']] and route['target_origin'] == b['origin']
        accept(a, b, route, 'in-a', status=403)
        rule(b, 'import', a, a, 'in-a')
        accept(a, b, route, 'in-a', actor=4, status=403)
        accept(a, b, route | {'target_origin': c['origin']}, 'in-a', status=403)
        accept(a, b, route | {'payloads': [{'path': 'module.ttl', 'content': 'AAAA'}]}, 'in-a', status=400)
        accept(a, b, route | {'envelope': '{}'}, 'in-a', status=400)
        accept(a, b, route | {'object': selection | {'manifest_digest': '0' * 64}}, 'in-a', status=400)
        body = json.dumps(route | {'grant_id': 'in-a'}).encode()
        auth = authorize(signer, b['endpoint'], 'POST', PROJECT + IMPORT, body, key(a['actor']))
        start_import = monotonic()
        receipt = accept(a, b, route, 'in-a', authorization=auth)
        import_ms = (monotonic() - start_import) * 1000
        start_replay = monotonic()
        assert receipt == accept(a, b, route, 'in-a', authorization=auth)
        replay_ms = (monotonic() - start_replay) * 1000
        assert receipt == accept(a, b, route, 'in-a')
        assert receipt['route'] == [a['origin'], b['origin']] and receipt['object'] == selection

        b['post'](READ, selection, secret=key(a['actor']), status=403)
        assert b['post'](READ, selection, secret=key(3))['receipt'] == receipt
        b['post']('/registry/read', j1_key(selection), secret=key(3), status=403)
        b['post'](READ, selection, secret=key(7), status=403)
        b['post']('/registry/read', j1_key(selection), secret=key(7), status=404)
        b['post'](READ, private, secret=key(3), status=403)
        # B's independent permission to import from A is insufficient to export to C.
        grant(b, signer, 'out-c', c['actor'], 'read', mirror_branch('export'))
        grant(c, signer, 'in-b', b['actor'], 'write', mirror_branch('import'))
        export(b, c, selection, 'out-c', status=403)
        rule(b, 'export', c, a, 'out-c')
        onward = export(b, c, selection, 'out-c')
        accept(b, c, onward, 'in-b', status=403)
        rule(c, 'import', b, a, 'in-b')
        at_c = accept(b, c, onward, 'in-b')
        assert at_c['route'] == ORIGINS[:3] and onward['envelope'] == route['envelope']
        assert c['post'](READ, selection, secret=key(3))['receipt'] == at_c

        # The A→B→C→A cycle remains blocked even with matching directional rules.
        grant(c, signer, 'out-a', a['actor'], 'read', mirror_branch('export'))
        grant(a, signer, 'in-c', c['actor'], 'write', mirror_branch('import'))
        rule(c, 'export', a, a, 'out-a')
        rule(a, 'import', c, a, 'in-c')
        capped = export(c, a, selection, 'out-a', status=409)
        assert 'hop limit' in capped['error']
        grant(b, signer, 'out-a', a['actor'], 'read', mirror_branch('export'))
        rule(b, 'export', a, a, 'out-a')
        assert 'cycle' in export(b, a, selection, 'out-a', status=409)['error']
        attempted_return = onward | {
            'peer_origin': c['origin'], 'target_origin': a['origin'], 'route': [a['origin'], c['origin']],
        }
        rejection = accept(c, a, attempted_return, 'in-c', status=409)
        assert 'return to its origin' in rejection['error']

        # A shortened peer-attested path cannot rewrite the existing receipt.
        grant(b, signer, 'in-c', c['actor'], 'write', mirror_branch('import'))
        rule(b, 'import', c, a, 'in-c')
        repeated = attempted_return | {'target_origin': b['origin']}
        assert accept(c, b, repeated, 'in-c') == receipt
        forged_route = repeated | {'route': [a['origin'], a['origin'], c['origin']]}
        assert 'hop limit' in accept(c, b, forged_route, 'in-c', status=409)['error']
        equivocation = signed_bundle(a, signer, selection['name'], selection['version'], b'equivocation',
                                     NAMESPACE, 'workflow')
        assert 'pin differs' in accept(c, b, repeated | equivocation, 'in-c', status=409)['error']

        # C's original may be mirrored into B without causing A to trust C.
        own_c = publish(c, signer, data=b'independent C')
        assert j1_key(own_c) == j1_key(selection)
        grant(c, signer, 'out-b', b['actor'], 'read', mirror_branch('export'))
        rule(c, 'export', b, c, 'out-b')
        rule(b, 'import', c, c, 'in-c')
        from_c = export(c, b, own_c, 'out-b')
        c_at_b = accept(c, b, from_c, 'in-c')
        assert c_at_b['object'] == own_c
        rule(b, 'export', a, c, 'out-a')
        candidate = export(b, a, own_c, 'out-a')
        grant(a, signer, 'in-b', b['actor'], 'write', mirror_branch('import'))
        rule(a, 'import', b, a, 'in-b')
        accept(b, a, candidate, 'in-b', status=403)
        a['post'](READ, own_c, secret=key(3), status=404)

        # Revoking an existing scoped grant fences replays. Source withdrawal
        # also stops fresh local exports, while imported copies remain audit evidence.
        b['post']('/grants/in-a/revoke', {})
        accept(a, b, route, 'in-a', status=403)
        rule(b, 'export', c, a, 'out-c', enabled=False)
        export(b, c, selection, 'out-c', status=403)
        a['post']('/registry/revoke', j1_key(selection) | {'manifest_digest': selection['manifest_digest']})
        export(a, b, selection, 'out-b', status=410)
        assert b['post'](READ, selection, secret=key(3))['receipt'] == receipt

    with closing(sqlite3.connect(project_db(b['state']))) as db:
        assert db.execute('SELECT COUNT(*) FROM registry_mirrored_manifests').fetchone() == (2,)
        assert db.execute('SELECT COUNT(*) FROM registry_manifests').fetchone() == (0,)
        for action in ('UPDATE registry_mirrored_manifests SET name = name',
                       'DELETE FROM registry_mirrored_manifests',
                       'INSERT OR REPLACE INTO registry_mirrored_manifests SELECT * FROM registry_mirrored_manifests'):
            try:
                db.execute(action)
            except sqlite3.IntegrityError as error:
                assert 'immutable' in str(error), error
            else:
                raise AssertionError(action)
    with host(b['state']) as restarted:
        reply = signed_post(restarted, signer, READ, selection, secret=key(3))
        assert reply['receipt'] == receipt and reply['envelope'] == route['envelope']
        assert b64decode(reply['payloads'][0]['content']) == b'A' * (32 * 1024)

    payload_bytes = sum(len(b64decode(file['content'])) for file in route['payloads'])
    assert payload_bytes == 32768 and onward['payloads'] == route['payloads']
    print(json.dumps({'sites': 3, 'durable_mirrors_at_b': 2, 'payload_bytes_each_hop': payload_bytes,
                      'export_ms': round(export_ms, 2), 'import_ms': round(import_ms, 2),
                      'exact_replay_ms': round(replay_ms, 2),
                      'wall_ms': round((monotonic() - start) * 1000, 2)}, sort_keys=True), flush=True)


def j1_key(selection):
    return {field: selection[field] for field in ('publisher', 'namespace', 'name', 'version')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('host', choices=('native', 'workerd'))
    parser.add_argument('--native', type=Path)
    parser.add_argument('--worker-config', type=Path)
    parser.add_argument('--signer', type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix='tix-manifest-mirror-') as temporary:
        state = Path(temporary)
        for name in list(os.environ):
            if name.startswith('TIXOLOGY_'):
                del os.environ[name]
        os.environ.update(CLOUDFLARE_CF_FETCH_ENABLED='false',
                          CLOUDFLARE_DEV_REGISTRY_PATH=str(state / 'wrangler'))
        host = (partial(native, executable=args.native.resolve() if args.native else None)
                if args.host == 'native' else
                partial(worker, config=args.worker_config.resolve()) if args.worker_config else suite_worker())
        exercise(host, state, args.signer.resolve() if args.signer else build_signer())


if __name__ == '__main__':
    main()
