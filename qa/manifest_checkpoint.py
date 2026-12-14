"""Exercise a signed mirror checkpoint across a local three-site partition."""
import argparse
from base64 import b64decode, b64encode
from contextlib import ExitStack, closing
from functools import partial
from http.client import RemoteDisconnected
import json
import os
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time

from manifest_mirror import ORIGINS, READ, accept, export, grant, j1_key, key, mirror_branch, publish, rule, seed
from rdf_revision_index import PROJECT, authorize, build_signer, project_db, signed_post
from registry_sync import relay
from run import native, suite_worker, worker

ROUTE = '/registry/mirror/checkpoint'


def signed_checkpoint(signer, publisher_actor, object_pin, sequence, issued_at, state='active'):
    checkpoint = {'schema': 1, 'object': object_pin, 'sequence': sequence, 'issued_at': issued_at, 'state': state}
    envelope = subprocess.check_output([signer, 'sign-registry-checkpoint'], input=json.dumps(checkpoint).encode(),
                                       env={'TIXOLOGY_SECRET_KEY': key(publisher_actor)}, timeout=15)
    return {'object': object_pin, 'envelope': envelope.decode().strip()}


def link(src, dest, original, signer, suffix):
    outbound, inbound = 'out-' + suffix, 'in-' + suffix
    grant(src, signer, outbound, dest['actor'], 'read', mirror_branch('export'))
    grant(dest, signer, inbound, src['actor'], 'write', mirror_branch('import'))
    rule(src, 'export', dest, original, outbound)
    rule(dest, 'import', src, original, inbound)
    return outbound, inbound


def delivery(src, dest, object_pin, outbound, status=200):
    return src['post'](ROUTE + '/export', {'object': object_pin, 'target_origin': dest['origin'], 'grant_id': outbound},
                       secret=key(dest['actor']), status=status)


def receive(src, dest, bundle, inbound, status=200, *, authorization=None, actor=None):
    return dest['post'](ROUTE + '/import', bundle | {'grant_id': inbound}, status=status,
                        secret=key(src['actor'] if actor is None else actor), authorization=authorization)


def local_status(node, object_pin):
    return node['post'](ROUTE + '/status', object_pin, secret=key(3))


def measure_storage(nodes):
    result = {}
    for label, node in zip('abc', nodes, strict=True):
        path = project_db(node['state'])
        file_bytes = sum(item.stat().st_size for item in (path, Path(str(path) + '-wal'), Path(str(path) + '-shm'))
                         if item.exists())
        with closing(sqlite3.connect(path, timeout=5)) as db:
            mirrors, mirror_bytes = db.execute(
                'SELECT count(*), coalesce(sum(length(manifest)+length(envelope)+length(payloads)+length(route)+length(receipt)),0) '
                'FROM registry_mirrored_manifests').fetchone()
            checkpoints, checkpoint_bytes = db.execute(
                'SELECT count(*), coalesce(sum(length(envelope)+length(route)+length(receipt)),0) '
                'FROM registry_mirror_checkpoints').fetchone()
        result[label] = {'database_files_bytes': file_bytes, 'mirror_records': mirrors,
                         'checkpoint_records': checkpoints, 'mirror_documents_bytes': mirror_bytes,
                         'checkpoint_documents_bytes': checkpoint_bytes}
    return result


def exercise(host, state, signer):
    state.mkdir(parents=True, exist_ok=True)
    timings, snapshots = {}, {}
    started = monotonic()
    with ExitStack() as running:
        a_path, b_path, c_path = [state / label for label in 'abc']
        a_endpoint = running.enter_context(host(a_path))
        b_endpoint, b_calls, b_overrides, _ = running.enter_context(relay(host, b_path))
        c_endpoint, c_calls, c_overrides, restart_c = running.enter_context(relay(host, c_path))
        a, b, c = [seed(endpoint, signer, path, actor, origin, publisher)
                   for endpoint, path, actor, origin, publisher in zip(
                       (a_endpoint, b_endpoint, c_endpoint), (a_path, b_path, c_path), (2, 5, 6),
                       ORIGINS[:3], (12, 15, 16), strict=True)]
        ab, ba = link(a, b, a, signer, 'ab')
        bc, cb = link(b, c, a, signer, 'bc')
        original = publish(a, signer, data=b'A' * 32768)
        pending = publish(a, signer, name='not-yet-received', data=b'B' * 1024)
        assert local_status(c, original)['freshness'] == 'unknown'
        snapshots['baseline'] = measure_storage((a, b, c))

        # Sequence 1 is fresh now but ages out while B→C is disconnected.
        issued = int(time()) - 20
        active = signed_checkpoint(signer, a['publisher_actor'], original, 1, issued)
        a['post'](ROUTE + '/register', active, secret=key(a['publisher_actor']), status=403)
        a['post'](ROUTE + '/register', signed_checkpoint(
            signer, a['publisher_actor'], original, 1, issued, 'withdrawn'), status=409)
        registered = a['post'](ROUTE + '/register', active)
        assert registered == a['post'](ROUTE + '/register', active)
        a['post'](ROUTE + '/export', {'object': original, 'target_origin': b['origin'], 'grant_id': ab},
                  secret=key(4), status=403)

        def sync(src, dest, pin, outbound, inbound):
            checkpoint = delivery(src, dest, pin, outbound)
            assert 'payloads' not in checkpoint
            receipt = receive(src, dest, checkpoint, inbound)
            current = local_status(dest, pin)
            assert current['checkpoint_receipt'] == receipt
            transferred = 0
            if current['freshness'] != 'withdrawn' and not current['payload_present']:
                payload = export(src, dest, pin, outbound)
                accept(src, dest, payload, inbound)
                transferred = sum(len(b64decode(item['content'])) for item in payload['payloads'])
            return receipt, transferred

        started_cold = monotonic()
        at_b, cold_b = sync(a, b, original, ab, ba)
        at_c, cold_c = sync(b, c, original, bc, cb)
        timings['cold_ms'] = round((monotonic() - started_cold) * 1000, 2)
        assert (cold_b, cold_c) == (32768, 32768)
        assert at_c['route'] == ORIGINS[:3] and at_b['checkpoint_digest'] == at_c['checkpoint_digest']
        status_before = local_status(c, original)
        assert status_before['freshness'] == 'fresh' and status_before['payload_present']
        payload_at_c = c['post'](READ, original, secret=key(3))['receipt']
        cached_original_at_c = export(b, c, original, bc)
        accept(a, b, export(a, b, pending, ab), ba)
        cached_pending_at_c = export(b, c, pending, bc)
        assert not local_status(c, pending)['payload_present']
        snapshots['cold'] = measure_storage((a, b, c))

        started_warm = monotonic()
        warm_b = sync(a, b, original, ab, ba)
        warm_c = sync(b, c, original, bc, cb)
        timings['warm_ms'] = round((monotonic() - started_warm) * 1000, 2)
        assert warm_b == (at_b, 0) and warm_c == (at_c, 0)
        assert local_status(c, original)['checkpoint_receipt']['recorded_at'] == at_c['recorded_at']

        # A second valid signed statement at the same sequence has a different
        # digest and cannot replace the committed checkpoint.
        conflict = signed_checkpoint(signer, a['publisher_actor'], original, 1, issued + 1)
        package = delivery(a, b, original, ab)
        receive(a, b, package | {'envelope': conflict['envelope']}, ba, status=409)
        receive(a, b, package, ba, status=403, actor=4)
        receive(a, b, package | {'target_origin': c['origin']}, ba, status=403)
        outsider = signed_checkpoint(signer, b['publisher_actor'], original | {'publisher': b['publisher']}, 2, issued)
        receive(a, b, package | {'envelope': outsider['envelope']}, ba, status=400)
        wrong_root = original | {'manifest_digest': 'c' * 64}
        wrong_checkpoint = signed_checkpoint(signer, a['publisher_actor'], wrong_root, 2, issued)
        receive(a, b, package | wrong_checkpoint, ba, status=409)
        next_active = signed_checkpoint(signer, a['publisher_actor'], original, 2, issued)
        a['post'](ROUTE + '/register', next_active)
        assert sync(a, b, original, ab, ba)[1] == 0
        assert sync(b, c, original, bc, cb)[1] == 0
        before_partition_checkpoint = delivery(b, c, original, bc)
        assert local_status(c, original)['checkpoint_receipt']['sequence'] == 2
        assert receive(a, b, package, ba) == at_b
        assert local_status(b, original)['checkpoint_receipt']['sequence'] == 2
        receive(a, b, package | {'envelope': conflict['envelope']}, ba, status=409)

        b_overrides[('/mirror/checkpoint/export', None)] = 503
        b_overrides[('/mirror/export', None)] = 503
        delivery(b, c, original, bc, status=503)
        export(b, c, original, bc, status=503)
        before = len(b_calls)
        grant(c, signer, 'private-writer', c['publisher_actor'], 'write', '/spec/registry/engineering/private/')
        c['post']('/registry/authority', {'grant_id': 'private-writer', 'kind': 'workflow', 'enabled': True})
        private = publish(c, signer, name='local-during-partition', namespace='engineering/private',
                          grant_id='private-writer')
        private_receipt = c['post']('/registry/read', j1_key(private))['receipt']
        assert private_receipt['manifest_digest'] == private['manifest_digest'] and len(b_calls) == before

        # A and B can still reconcile while the restricted link to C is down.
        for pin, sequence in ((original, 3), (pending, 1)):
            a['post']('/registry/revoke', j1_key(pin) | {'manifest_digest': pin['manifest_digest']})
            delivery(a, b, pin, ab, status=410)
            if pin == original:
                assert a['post'](ROUTE + '/register', active) == registered
                delivery(a, b, pin, ab, status=410)
            withdrawn = signed_checkpoint(signer, a['publisher_actor'], pin, sequence, int(time()), 'withdrawn')
            terminal_source = a['post'](ROUTE + '/register', withdrawn)
            assert a['post'](ROUTE + '/register', withdrawn) == terminal_source
            if pin == original:
                a['post'](ROUTE + '/register', active, status=410)
            terminal_b, nbytes = sync(a, b, pin, ab, ba)
            assert terminal_b['state'] == 'withdrawn' and not nbytes
            b['post'](READ, pin, secret=key(3), status=410)
        until = monotonic() + 25
        while local_status(c, original)['freshness'] != 'stale':
            assert monotonic() < until, 'known checkpoint did not age out during partition'
            sleep(0.2)
        stale = local_status(c, original)
        assert stale['age_seconds'] >= 30 and stale['checkpoint_receipt']['sequence'] == 2
        assert c['post'](READ, original, secret=key(3))['receipt'] == payload_at_c
        snapshots['partition'] = measure_storage((a, b, c))

        b_overrides.clear()
        assert receive(b, c, before_partition_checkpoint, cb) == stale['checkpoint_receipt']
        assert local_status(c, original)['freshness'] == 'stale'
        export(b, c, original, bc, status=410)
        checkpoint_to_c = delivery(b, c, original, bc)
        assert 'payloads' not in checkpoint_to_c
        lost = []
        def drop(reply):
            lost.append(reply)
            return None

        body = json.dumps(checkpoint_to_c | {'grant_id': cb}).encode()
        auth = authorize(signer, c_endpoint, 'POST', PROJECT + ROUTE + '/import', body, key(b['actor']))
        c_overrides[('/mirror/checkpoint/import', None)] = drop
        started_reconnect = monotonic()
        try:
            receive(b, c, checkpoint_to_c, cb, authorization=auth)
        except RemoteDisconnected:
            assert len(lost) == 1
        else:
            raise AssertionError('expected a lost reply after the withdrawal commit')
        c_overrides.clear()
        restart_c()
        retired = receive(b, c, checkpoint_to_c, cb, authorization=auth)
        timings['withdrawal_replay_with_restart_ms'] = round((monotonic() - started_reconnect) * 1000, 2)
        assert retired == lost[0] and retired['state'] == 'withdrawn'
        assert local_status(c, original)['freshness'] == 'withdrawn'
        assert c['post']('/registry/mirror/receipt', original, secret=key(3)) == payload_at_c
        c['post'](READ, original, secret=key(3), status=410)
        accept(b, c, cached_original_at_c, cb, status=410)
        receive(b, c, checkpoint_to_c | {'envelope': next_active['envelope']}, cb, status=410)

        at_pending, resumed_bytes = sync(b, c, pending, bc, cb)
        assert at_pending['state'] == 'withdrawn' and resumed_bytes == 0
        assert not local_status(c, pending)['payload_present']
        c['post'](READ, pending, secret=key(3), status=410)
        accept(b, c, cached_pending_at_c, cb, status=410)
        assert c['post']('/registry/read', j1_key(private))['receipt'] == private_receipt
        snapshots['reconciled'] = measure_storage((a, b, c))

    with closing(sqlite3.connect(project_db(c_path))) as db:
        assert db.execute('SELECT count(*) FROM registry_mirror_checkpoints').fetchone() == (4,)
        assert db.execute('SELECT count(*) FROM registry_mirrored_manifests').fetchone() == (1,)
        for statement in ('UPDATE registry_mirror_checkpoints SET state=state',
                          'DELETE FROM registry_mirror_checkpoints',
                          'INSERT OR REPLACE INTO registry_mirror_checkpoints SELECT * FROM registry_mirror_checkpoints'):
            try:
                db.execute(statement)
            except sqlite3.IntegrityError as error:
                assert 'immutable' in str(error), error
            else:
                raise AssertionError(statement)
    assert c_calls
    print(json.dumps({'sites': 3, 'cold_payload_bytes': cold_b + cold_c, 'warm_payload_bytes': warm_b[1] + warm_c[1],
                      'reconnect_payload_bytes': resumed_bytes, 'stale_age_seconds': stale['age_seconds'],
                      'storage_samples': snapshots, 'wall_ms': round((monotonic() - started) * 1000, 2),
                      **timings}, sort_keys=True), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('host', choices=('native', 'workerd'))
    parser.add_argument('--native', type=Path)
    parser.add_argument('--worker-config', type=Path)
    parser.add_argument('--signer', type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix='tix-manifest-checkpoint-') as temporary:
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
