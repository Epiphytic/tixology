"""Rehearse signed findings exchange across two independent local registries."""

import argparse
from base64 import b64decode, b64encode
from dataclasses import asdict, replace
from functools import partial
from http.client import RemoteDisconnected
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic

from composable_approval import ClosedWindow, InvalidDecision, canonical, digest
from finding_exchange import Consent, Exchange, OriginalSource
from finding_export import Correction, Destination, SUBJECT, prepare_finding
from formatting_trial import Trial
from manifest_registry import OPERATOR, key, public
from rdf_revision_index import signed_post
from registry_sync import fixture_env, invocation, relay, sync
from run import cargo_target, native, suite_worker, worker

ROOT = Path(__file__).resolve().parents[1]
POLICY = Path(__file__).with_name('fixtures') / 'finding-export-policy.json'
NAMESPACE = 'findings/formatting'
DESTINATIONS = [Destination(f'https://finding-{node}.invalid', NAMESPACE) for node in ('a', 'b')]
NOW = 120
EXPIRY = 140


def selection(receipt, pinned=False):
    fields = ['publisher', 'namespace', 'name', 'version']
    if pinned:
        fields.append('manifest_digest')
    return {field: receipt[field] for field in fields}


def setup(endpoint, signer, target):
    post = partial(signed_post, endpoint, signer)
    post('/bootstrap', {'recipient': OPERATOR}, status=201)
    post('/registry/configure', {'origin': target.origin})
    for actor, grant, action in ((2, 'publisher', 'write'), (3, 'reader', 'read')):
        post('/grants', {'id': grant, 'parent_id': 'root-spec', 'recipient': public(signer, actor),
                         'branch': '/spec/registry/' + target.namespace + '/', 'actions': [action],
                         'delegable': False}, status=201)
    return post, Exchange(target, endpoint, 'publisher', public(signer, 2))


def consent(signer, directory, report, policy, target, correction=None, *, publisher_scope=None):
    prepared = prepare_finding(report, policy, target, EXPIRY, correction=correction,
                               publisher_scope=publisher_scope)
    with TemporaryDirectory(prefix='private-review-', dir=directory) as temporary:
        authority = Path(temporary) / 'authority.json'
        authority.write_bytes(canonical(prepared.authority()))
        helper = signer.with_name('examples') / 'composable-approval'
        envelope = subprocess.check_output(
            [helper, 'http://127.0.0.1:1', authority, 'approve', str(NOW), 'export-reviewer'],
            env={}, timeout=10,
        )
    return Consent(report, policy, prepared.artifact, envelope, EXPIRY, correction)


def refuse(denied, action):
    try:
        action()
    except denied:
        return
    raise AssertionError(f'expected {denied.__name__}')


def wire_payload(exchange, signer, permit, artifact):
    manifest = exchange._manifest(permit)
    envelope = subprocess.check_output([signer, 'sign-registry-manifest'], input=canonical(manifest),
                                       env={'TIXOLOGY_SECRET_KEY': key(2)}, timeout=10, text=False).decode().strip()
    return {'grant_id': 'publisher', 'envelope': envelope, 'payloads': [
        {'path': SUBJECT, 'content': b64encode(artifact).decode()},
    ]}


def prove_no_install(cli, directory, cache, receipt):
    args = ['registry', 'rehearse', 'qualify', '--cache', cache, '--expected-generation', '0',
            '--registry-origin', receipt['origin']]
    for name, value in selection(receipt, pinned=True).items():
        args.extend(('--' + name.replace('_', '-'), value))
    env = {key: value for key, value in fixture_env(directory).items() if not key.startswith('TIXOLOGY_')}
    result = subprocess.run([cli, *args], cwd=directory, env=env, capture_output=True, text=True, timeout=15)
    assert result.returncode and 'registry workflow bundle must contain exactly' in result.stderr, result.stderr


def exercise(cli, host, state):
    state.mkdir(parents=True, exist_ok=True)
    original_trial, amended_trial = state / 'original-trial', state / 'corrected-trial'
    original_trial.mkdir()
    amended_trial.mkdir()
    base, correction_trial = Trial(original_trial, 'normal'), Trial(amended_trial, 'overhead')
    source, correction_source = canonical(base.run()), canonical(correction_trial.run())
    signer, policy = base.signer(), POLICY.read_bytes()
    timings = {}
    wire_requests = []

    def record(route, body):
        if route == '/publish':
            wire_requests.append(body)

    with relay(host, state / 'registry-a') as (endpoint_a, calls_a, _, _), \
            relay(host, state / 'registry-b', observe_request=record) as (endpoint_b, calls_b, overrides, restart):
        post_a, node_a = setup(endpoint_a, signer, DESTINATIONS[0])
        post_b, node_b = setup(endpoint_b, signer, DESTINATIONS[1])
        permit_a, permit_b = [consent(signer, state, source, policy, node.destination,
                                     publisher_scope=node.publisher_scope()) for node in (node_a, node_b)]
        generic = consent(signer, state, source, policy, node_b.destination)
        assert permit_a.artifact == permit_b.artifact and permit_a.envelope != permit_b.envelope
        post_a('/registry/authority', {'grant_id': 'publisher', 'kind': 'optimization_finding', 'enabled': True})

        before_a, before_b = len(calls_a), len(calls_b)
        refuse(InvalidDecision, lambda: node_b.publish(signer, key(2), permit_a, now=NOW))
        refuse(InvalidDecision, lambda: node_b.publish(signer, key(2), generic, now=NOW))
        refuse(InvalidDecision, lambda: replace(node_b, grant_id='another-grant').publish(
            signer, key(2), permit_b, now=NOW,
        ))
        refuse(InvalidDecision, lambda: replace(node_b, publisher=public(signer, 4)).publish(
            signer, key(4), permit_b, now=NOW,
        ))
        refuse(InvalidDecision, lambda: node_b.publish(signer, key(2), replace(permit_b, artifact=b'modified'), now=NOW))
        refuse(ClosedWindow, lambda: node_b.publish(signer, key(2), permit_b, now=EXPIRY))
        assert (len(calls_a), len(calls_b)) == (before_a, before_b)
        body = wire_payload(node_b, signer, permit_b, permit_b.artifact)
        post_b('/registry/publish', body, secret=key(2), status=403)
        post_b('/registry/authority', {'grant_id': 'publisher', 'kind': 'optimization_finding', 'enabled': True})
        post_b('/registry/publish', body, secret=key(4), status=403)
        post_b('/registry/publish', wire_payload(node_b, signer, permit_b, b'modified'), secret=key(2), status=400)
        post_b('/registry/publish', wire_payload(node_a, signer, permit_a, permit_a.artifact), secret=key(2), status=403)
        post_b('/registry/discover', {'namespace': NAMESPACE}, secret=key(4), status=403)
        reader_b = partial(post_b, secret=key(3))
        assert reader_b('/registry/discover', {'namespace': NAMESPACE})['receipts'] == []

        start = monotonic()
        original = node_a.publish(signer, key(2), permit_a, now=NOW)
        timings['publish_a_ms'] = round((monotonic() - start) * 1000, 2)
        assert node_a.readback(signer, key(3), permit_a) == original
        lost = []
        def drop(reply):
            lost.append(reply)
            return None

        overrides[('/publish', None)] = drop
        sent_before = len(wire_requests)
        start = monotonic()
        refuse(RemoteDisconnected, lambda: node_b.publish(signer, key(2), permit_b, now=NOW))
        timings['publish_b_lost_reply_ms'] = round((monotonic() - start) * 1000, 2)
        overrides.clear()
        assert len(lost) == 1 and len(wire_requests) == sent_before + 1
        sent = wire_requests[-1]
        assert set(sent) == {'grant_id', 'envelope', 'payloads'}
        assert sent['payloads'] == [{'path': SUBJECT, 'content': b64encode(permit_b.artifact).decode()}]
        submitted = json.loads(b64decode(json.loads(sent['envelope'])['payload']))
        assert submitted['predicate'] == node_b._manifest(permit_b)
        sent_bytes = canonical(sent)
        for private in (permit_b.envelope, permit_b.policy_bytes, permit_b.report_bytes):
            assert private not in sent_bytes and b64encode(private) not in sent_bytes
        restart()
        before_retry = len(calls_b)
        refuse(ClosedWindow, lambda: node_b.publish(signer, key(2), permit_b, now=EXPIRY))
        assert len(calls_b) == before_retry
        start = monotonic()
        readback = node_b.readback(signer, key(3), permit_b)
        timings['readback_ms'] = round((monotonic() - start) * 1000, 2)
        assert readback == lost[0]
        start = monotonic()
        retry = node_b.publish(signer, key(2), permit_b, now=NOW + 1)
        timings['publish_b_replay_ms'] = round((monotonic() - start) * 1000, 2)
        assert retry == readback
        assert retry['manifest_digest'] != original['manifest_digest']
        assert reader_b('/registry/discover', {'namespace': NAMESPACE})['receipts'] == [retry]
        raw = reader_b('/registry/read', selection(retry))
        assert digest(raw['envelope'].encode()) == retry['envelope_digest']

        cache = state / 'reader-cache'
        entered, release = Event(), Event()
        overrides[('/payload', SUBJECT)] = (entered, release)
        before_download = len(calls_b)
        start = monotonic()
        child = subprocess.Popen(invocation(cli, endpoint_b, selection(retry, pinned=True), cache, DESTINATIONS[1].origin),
                                 cwd=state, env=fixture_env(state), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            assert entered.wait(timeout=15), 'reader did not reach payload transfer'
            child.kill()
            child.communicate(timeout=5)
            assert child.returncode < 0
            assert not (cache / ('manifest-' + retry['manifest_digest'] + '.dsse.json')).exists()
        finally:
            release.set()
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=5)
        timings['interrupted_ms'] = round((monotonic() - start) * 1000, 2)
        interrupted = [call for call in calls_b[before_download:] if call[0] == '/payload']
        assert interrupted == [('/payload', SUBJECT, 0, 0)], interrupted
        overrides.clear()
        restart()
        start = monotonic()
        resumed = sync(cli, state, endpoint_b, selection(retry, pinned=True), cache, registry=DESTINATIONS[1].origin)
        timings['resumed_ms'] = round((monotonic() - start) * 1000, 2)
        warm = sync(cli, state, endpoint_b, selection(retry, pinned=True), cache, registry=DESTINATIONS[1].origin)
        assert resumed['payload_bytes'] == len(permit_b.artifact) and warm['payload_bytes'] == 0
        stored = (cache / ('blob-' + digest(permit_b.artifact))).read_bytes()
        assert stored == permit_b.artifact and json.loads(stored)['live_execution_authorized'] is False
        prove_no_install(cli, state, cache, retry)

        original_reference = Correction(origin=original['origin'], **selection(original, pinned=True))
        amendment = consent(signer, state, correction_source, policy, DESTINATIONS[1], original_reference,
                            publisher_scope=node_b.publisher_scope())
        original_source = OriginalSource(node_a, key(3))
        before_correction = len(calls_b)
        for altered_reference in (replace(original_reference, manifest_digest='0' * 64),
                                  replace(original_reference, namespace='findings/alternate')):
            refuse(InvalidDecision, lambda: node_b.publish(
                signer, key(2), replace(amendment, correction=altered_reference), now=NOW,
                original_source=original_source,
            ))
        unrelated = consent(signer, state, correction_source, policy, DESTINATIONS[1],
                            replace(original_reference, manifest_digest='0' * 64),
                            publisher_scope=node_b.publisher_scope())
        refuse(ValueError, lambda: node_b.publish(
            signer, key(2), unrelated, now=NOW, original_source=original_source,
        ))
        refuse(ValueError, lambda: node_b.publish(
            signer, key(2), amendment, now=NOW, original_source=OriginalSource(node_b, key(3)),
        ))
        assert len(calls_b) == before_correction
        correction = node_b.publish(signer, key(2), amendment, now=NOW, original_source=original_source)
        assert correction['version'] != retry['version'] and correction['kind'] == 'optimization_finding'
        amendment_record = reader_b('/registry/read', selection(correction))
        assert amendment_record['manifest']['dependencies'] == [asdict(original_reference)]
        assert json.loads(amendment.artifact)['correction_of'] == asdict(original_reference)
        assert json.loads(amendment.artifact)['live_execution_authorized'] is False
        assert amendment_record['manifest']['evidence'] == []
        amended = sync(cli, state, endpoint_b, selection(correction, pinned=True), cache, registry=DESTINATIONS[1].origin)
        assert amended['payload_bytes'] == len(amendment.artifact)
        assert (cache / ('blob-' + digest(amendment.artifact))).read_bytes() == amendment.artifact
        prove_no_install(cli, state, cache, correction)
        assert post_a('/registry/read', selection(original), secret=key(3))['receipt'] == original
        assert reader_b('/registry/read', selection(retry)) == raw

        withdrawn = post_b('/registry/revoke', selection(retry, pinned=True))
        assert withdrawn['manifest_digest'] == retry['manifest_digest']
        post_b('/registry/publish', body, secret=key(2), status=410)
        sync(cli, state, endpoint_b, selection(retry, pinned=True), cache, registry=DESTINATIONS[1].origin, error='410 Gone')
        assert node_b.readback(signer, key(3), permit_b) == retry
        post_b('/grants/publisher/revoke', {})
        post_b('/registry/publish', wire_payload(node_b, signer, amendment, amendment.artifact), secret=key(2), status=403)
        assert node_a.publish(signer, key(2), permit_a, now=NOW + 1) == original
    print(json.dumps({
        'finding_bytes': len(permit_b.artifact), 'correction_bytes': len(amendment.artifact),
        'interrupted_payload_bytes': sum(call[-1] for call in interrupted),
        'resumed_payload_bytes': resumed['payload_bytes'],
        'unchanged_payload_bytes': warm['payload_bytes'], **timings,
    }, sort_keys=True), flush=True)


FEATURE_ARGS = ['--features', 'workflow-role-preview']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('host', choices=('native', 'workerd'))
    parser.add_argument('--native', type=Path)
    parser.add_argument('--worker-config', type=Path)
    parser.add_argument('--cli', type=Path)
    args = parser.parse_args()
    manifest = ROOT / 'crates/cli/Cargo.toml'
    if args.cli is None:
        subprocess.run(['cargo', 'build', '--locked', '--manifest-path', manifest, *FEATURE_ARGS,
                        '--bin', 'tixology'], check=True)
    cli = args.cli.resolve() if args.cli else cargo_target(manifest) / 'debug/tixology'
    with TemporaryDirectory(prefix='tix-finding-exchange-') as temporary:
        for name in list(os.environ):
            if name.startswith('TIXOLOGY_'):
                del os.environ[name]
        state = Path(temporary)
        os.environ.update(CLOUDFLARE_CF_FETCH_ENABLED='false',
                          CLOUDFLARE_DEV_REGISTRY_PATH=str(state / 'wrangler'))
        host = (partial(native, executable=args.native.resolve() if args.native else None)
                if args.host == 'native' else
                partial(worker, config=args.worker_config.resolve()) if args.worker_config else suite_worker())
        exercise(cli, host, state)


if __name__ == '__main__':
    main()
