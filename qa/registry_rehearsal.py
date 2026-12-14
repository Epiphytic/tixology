"""Exercise private registry install, withdrawal and offline rollback."""
import argparse
from base64 import b64encode
from functools import partial
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic

from manifest_registry import NAMESPACE, ORIGINS, describe, join, key
from rdf_revision_index import build_signer
from registry_sync import relay, sync
from run import cargo_target, native, suite_worker, worker

ROOT = Path(__file__).resolve().parents[1]


def runner(cli, directory):
    proxies = {'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy'}
    env = {name: value for name, value in os.environ.items()
           if not name.startswith('TIXOLOGY_') and name.lower() not in proxies}
    env.update(HOME=str(directory), XDG_CONFIG_HOME=str(directory / 'config'),
               XDG_STATE_HOME=str(directory / 'state'))
    sandbox = shutil.which('sandbox-exec')
    if sandbox and subprocess.run([sandbox, '-p', '(version 1)(allow default)(deny network*)',
                                  '/usr/bin/true'], capture_output=True).returncode == 0:
        wrapper = [sandbox, '-p', '(version 1)(allow default)(deny network*)']
        network_guard = 'sandbox-exec deny network'
    else:
        wrapper = []
        # All CLI HTTP clients honor these proxy variables. In offline commands
        # also supply a malformed explicit endpoint so any transport setup fails.
        env.update(HTTP_PROXY='http://127.0.0.1:1', HTTPS_PROXY='http://127.0.0.1:1',
                   ALL_PROXY='http://127.0.0.1:1', NO_PROXY='')
        network_guard = 'invalid endpoint and forwarding disabled via proxy configuration'

    def command(*args, release=False, error=None):
        if release:
            invocation = [*wrapper, cli, '--origin', 'invalid-offline-endpoint', '--project', 'offline',
                          'registry', 'rehearse', *args]
        else:
            invocation = [*wrapper, cli, 'workflow', 'catalog', *args]
        result = subprocess.run(invocation, cwd=directory, env=env,
                                capture_output=True, timeout=30)
        if error:
            assert result.returncode and error in result.stderr.decode(), result.stderr.decode()
            return None
        assert result.returncode == 0, result.stderr.decode()
        return result.stdout

    return command, network_guard


def publish(post, signer, public, version, request, lock):
    files = {'lock.json': lock, 'request.json': request}
    manifest = dict(schema=1, origin=ORIGINS[0], publisher=public, namespace=NAMESPACE, name='workflow',
                    version=version, kind='workflow', license='Apache-2.0', dependencies=[], evidence=[],
                    payloads=[describe(path, data) for path, data in files.items()])
    envelope = subprocess.check_output([signer, 'sign-registry-manifest'], input=json.dumps(manifest),
                                       env={'TIXOLOGY_SECRET_KEY': key(2)}, text=True).strip()
    receipt = post('/registry/publish', {'grant_id': 'publisher', 'envelope': envelope, 'payloads': [
        {'path': path, 'content': b64encode(data).decode()} for path, data in files.items()]}, secret=key(2))
    return {field: receipt[field] for field in ('publisher', 'namespace', 'name', 'version', 'manifest_digest')}


def exercise(cli, host, state, signer):
    state.mkdir(parents=True, exist_ok=True)
    offline, network_guard = runner(cli, state)
    inspect = lambda: json.loads(offline('inspect', release=True))
    assert inspect()['generation'] == 0

    request = json.loads(offline('resolve', '--template'))
    bundles = []
    for gate in (False, True):
        request_path = state / f'request-{int(gate)}.json'
        request['approval_gate_enabled'] = gate
        request_path.write_text(json.dumps(request))
        lock = offline('resolve', request_path)
        bundles.append((request_path.read_bytes(), lock))

    cache = state / 'cache'
    timings = {}
    with relay(host, state / 'registry') as (endpoint, calls, _, _restart):
        root, publisher = join(endpoint, signer, ORIGINS[0])
        root('/registry/authority', {'grant_id': 'publisher', 'kind': 'workflow', 'enabled': True})
        versions = [publish(root, signer, publisher, str(index + 1), *bundle)
                    for index, bundle in enumerate([*bundles, bundles[1]])]
        discovered = root('/registry/discover', {'namespace': NAMESPACE}, secret=key(3))
        assert [r['manifest_digest'] for r in discovered['receipts']] == [v['manifest_digest'] for v in versions]
        for version in versions[:2]:
            assert sync(cli, state, endpoint, version, cache)['payload_bytes'] > 0
        assert sync(cli, state, endpoint, versions[2], cache)['payload_bytes'] == 0
        bytes_fetched = sum(item[-1] for item in calls)

        def activate(verb, version, generation, *extra, error=None):
            return offline(verb, '--cache', cache, '--registry-origin', ORIGINS[0],
                           '--expected-generation', str(generation),
                           *(flag for name, value in version.items()
                             for flag in ('--' + name.replace('_', '-'), value)),
                           *extra, release=True, error=error)

        def approval(version, generation):
            before = monotonic()
            report = activate('qualify', version, generation)
            timings[f'qualify_v{version["version"]}_ms'] = round((monotonic() - before) * 1000, 2)
            data = json.loads(report)
            assert data['manifest']['manifest_digest'] == version['manifest_digest']
            assert data['expected_generation'] == generation and data['execution_authorized'] is False
            assert len(data['lock_digest']) == 64
            return sha256(report).hexdigest(), data['lock_digest']

        def install(version, generation, consent, error=None):
            return activate('install', version, generation, '--approval-sha256', consent, error=error)

        before_offline = len(calls)
        one, two, three = versions
        approval1, lock1 = approval(one, 0)
        state1 = json.loads(install(one, 0, approval1))
        assert state1['generation'] == 1 and state1['active'] == one['manifest_digest']
        pinned = json.loads(offline('pin', 'baseline', '--cache', cache, '--expected-generation', '1', release=True))
        assert pinned['pins']['baseline']['lock_digest'] == lock1
        approval2, lock2 = approval(two, 1)
        assert lock1 != lock2
        install(two, 1, approval1, error='approval')
        install(two, 0, approval2, error='generation')
        object_path = cache / ('blob-' + sha256(bundles[1][0]).hexdigest())
        object_path.write_bytes(bytes(len(bundles[1][0])))
        install(two, 1, approval2, error='cache payload')
        object_path.write_bytes(bundles[1][0])
        state2 = json.loads(install(two, 1, approval2))
        assert state2['active'] == two['manifest_digest'] and state2['generation'] == 2
        offline_relay_calls = len(calls) - before_offline
        assert offline_relay_calls == 0
        withdrawal = root('/registry/revoke', two)
        assert withdrawal['manifest_digest'] == two['manifest_digest'] and withdrawal['origin'] == ORIGINS[0]
        sync(cli, state, endpoint, two, cache, error='410 Gone')

    candidate = withdrawal['manifest_digest']
    retired = json.loads(offline('retire', candidate, '--expected-generation', '2', release=True))
    assert retired['generation'] == 3 and retired['active'] is None and retired['retired'] == [candidate]
    offline('pin', 'held', '--cache', cache, '--expected-generation', '3', release=True, error='no active')
    activate('qualify', two, 3, error='retired')
    install(two, 3, approval2, error='retired')

    # Simulate the output of a previous harness by changing only its recorded
    # identity. Keep the old report internally consistent and its lock exact.
    state_file = state / 'config/tixology/registry-rehearsal/state.json'
    original = state_file.read_bytes()
    previous_harness = json.loads(original)
    installation = previous_harness['versions'][one['manifest_digest']]
    qualification = json.loads(installation['qualification'])
    qualification['harness_sha256'] = '0' * 64
    installation['qualification'] = json.dumps(qualification, sort_keys=True, separators=(',', ':')) + '\n'
    installation['qualification_sha256'] = sha256(installation['qualification'].encode()).hexdigest()
    old_state = json.dumps(previous_harness).encode()
    state_file.write_bytes(old_state)
    offline('rollback', '--cache', cache, '--expected-generation', '3', release=True, error='qualification differs')
    assert state_file.read_bytes() == old_state
    state_file.write_bytes(original)

    before = monotonic()
    fallback = json.loads(offline('rollback', '--cache', cache, '--expected-generation', '3', release=True))
    timings['rollback_ms'] = round((monotonic() - before) * 1000, 2)
    assert fallback['active'] == one['manifest_digest'] and fallback['generation'] == 4
    assert fallback['pins']['baseline']['lock_digest'] == lock1
    assert fallback == inspect()
    approval3, lock3 = approval(three, 4)
    assert lock3 == lock2 and approval3 != approval2
    assert json.loads(install(three, 4, approval3))['active'] == three['manifest_digest']
    prior = one['manifest_digest']
    late = json.loads(offline('retire', prior, '--expected-generation', '5', release=True))
    assert late['generation'] == 6 and late['active'] == three['manifest_digest']
    assert late['retired'] == sorted([prior, candidate])
    offline('rollback', '--cache', cache, '--expected-generation', '6', release=True, error='retired')
    pinned = json.loads(offline('pin', 'after-withdrawal', '--cache', cache, '--expected-generation', '6', release=True))
    assert pinned['pins']['after-withdrawal']['manifest_digest'] == three['manifest_digest']
    assert pinned['pins']['baseline']['manifest_digest'] == prior
    print(json.dumps({'payload_bytes': bytes_fetched, 'offline_relay_calls': offline_relay_calls,
                      'network_guard': network_guard, **timings}, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('host', choices=('native', 'workerd'))
    parser.add_argument('--native', type=Path)
    parser.add_argument('--worker-config', type=Path)
    parser.add_argument('--signer', type=Path)
    parser.add_argument('--cli', type=Path)
    parser.add_argument('--probe', action='store_true')
    args = parser.parse_args()
    manifest = ROOT / 'crates/cli/Cargo.toml'
    if args.cli is None:
        subprocess.run(['cargo', 'build', '--locked', '--manifest-path', manifest, '--features',
                        'workflow-role-preview', '--bin', 'tixology'], check=True)
    cli = args.cli.resolve() if args.cli else cargo_target(manifest) / 'debug/tixology'
    with TemporaryDirectory(prefix='tix-registry-rehearsal-') as temporary:
        for name in list(os.environ):
            if name.startswith('TIXOLOGY_'):
                del os.environ[name]
        state = Path(temporary)
        if args.probe:
            command, _ = runner(cli, state)
            assert json.loads(command('inspect', release=True))['generation'] == 0
            return
        os.environ.update(CLOUDFLARE_CF_FETCH_ENABLED='false',
                          CLOUDFLARE_DEV_REGISTRY_PATH=str(state / 'wrangler'))
        host = (partial(native, executable=args.native.resolve() if args.native else None)
                if args.host == 'native' else
                partial(worker, config=args.worker_config.resolve()) if args.worker_config else suite_worker())
        exercise(cli, host, state, args.signer.resolve() if args.signer else build_signer())


if __name__ == '__main__':
    main()
