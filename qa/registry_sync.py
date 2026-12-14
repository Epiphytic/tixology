"""Verify incremental registry sync against real disposable hosts."""
import argparse
from base64 import b64decode, b64encode
from contextlib import ExitStack, contextmanager
from functools import partial
from hashlib import sha256
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic
from urllib.parse import urlsplit

from manifest_registry import NAMESPACE, ORIGINS, describe, join, key, package, public
from rdf_neighborhood import BRANCH as EDGES, LEAVES, ROOT as TERM, DESTINATION, RELATION, commands
from rdf_revision_index import build_signer
from run import cargo_target, native, suite_worker, worker

ROOT = Path(__file__).resolve().parents[1]


def module(statements):
    data = ('\n'.join(statements) + '\n#').encode()
    return data + b' ' * (4096 - len(data))


ALPHA = module(EDGES)
BETA = module(LEAVES)
UPDATED = module(LEAVES + ['<urn:fixture:c> <urn:fixture:edition> "2" .'])


@contextmanager
def relay(host, state, *, observe_request=None):
    upstream = None
    calls = []
    overrides = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers['Content-Length']))
            route = '/' + self.path.rsplit('/registry/', 1)[-1]
            document = json.loads(body)
            key = route, document.get('path')
            if observe_request is not None:
                observe_request(route, document)
            override = overrides.get(key)
            if isinstance(override, tuple):
                entered, release = override
                calls.append((route, key[1], 0, 0))
                entered.set()
                release.wait(timeout=15)
                return
            # The client signs the public relay URL. Preserve it for origin validation.
            conn = HTTPConnection(upstream.hostname, upstream.port, timeout=15)
            try:
                if key in overrides and isinstance(overrides[key], int):
                    status, result = overrides[key], b'{"error":"fixture interrupted download"}'
                else:
                    conn.request('POST', self.path, body, dict(self.headers))
                    response = conn.getresponse()
                    status, result = response.status, response.read()
                    if key in overrides and status == 200:
                        reply = overrides[key](json.loads(result))
                        if reply is None:
                            calls.append((route, key[1], status, 0))
                            self.close_connection = True
                            return
                        result = json.dumps(reply).encode()
                payload = len(b64decode(json.loads(result)['content'])) if route == '/payload' and status == 200 else 0
                calls.append((route, key[1], status, payload))
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(result)))
                self.end_headers()
                self.wfile.write(result)
            finally:
                conn.close()

    with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server, ExitStack() as running:
        endpoint = f'http://127.0.0.1:{server.server_port}'

        def restart():
            nonlocal upstream
            running.close()
            upstream = urlsplit(running.enter_context(host(state, advertised_origin=endpoint)))

        restart()
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield endpoint, calls, overrides, restart
        finally:
            server.shutdown()
            thread.join()


def fixture_env(root, actor=3):
    return {**{name: value for name, value in os.environ.items() if not name.startswith('TIXOLOGY_')},
            'TIXOLOGY_SECRET_KEY': key(actor), 'XDG_CONFIG_HOME': str(root / 'config'),
            'XDG_STATE_HOME': str(root / 'state')}


def publish(post, signer, publisher, version, beta):
    files = {'alpha.ttl': ALPHA, 'beta.ttl': beta}
    manifest = dict(schema=1, origin=ORIGINS[0], publisher=publisher, namespace=NAMESPACE,
                    name='graph', version=version, kind='ontology_module', license='Apache-2.0',
                    payloads=[describe(path, data) for path, data in files.items()], dependencies=[], evidence=[])
    envelope = subprocess.check_output([signer, 'sign-registry-manifest'], input=json.dumps(manifest),
                                       env={'TIXOLOGY_SECRET_KEY': key(2)}, text=True).strip()
    receipt = post('/registry/publish', {'grant_id': 'publisher', 'envelope': envelope,
                                        'payloads': [{'path': path, 'content': b64encode(data).decode()}
                                                     for path, data in files.items()]}, secret=key(2))
    return {field: receipt[field] for field in ('publisher', 'namespace', 'name', 'version', 'manifest_digest')}


def invocation(cli, origin, selection, cache, registry=ORIGINS[0]):
    command = [cli, '--origin', origin, '--project', 'rdf-revision-index', 'registry', 'sync',
               '--registry-origin', registry, '--cache', cache]
    for name, value in selection.items():
        command.extend(('--' + name.replace('_', '-'), value))
    return command


def sync(cli, root, origin, selection, cache, *, registry=ORIGINS[0], actor=3, error=None):
    result = subprocess.run(invocation(cli, origin, selection, cache, registry), cwd=root, env=fixture_env(root, actor),
                            capture_output=True, text=True, timeout=20)
    if error is not None:
        assert result.returncode and error in result.stderr, result.stderr
        return
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def exercise(cli, host, state, signer):
    state.mkdir(parents=True, exist_ok=True)
    database, cache = state / 'database', state / 'cache'
    timings = {}
    with relay(host, database) as (endpoint, calls, overrides, restart):
        post, publisher = join(endpoint, signer, ORIGINS[0])
        post('/registry/authority', {'grant_id': 'publisher', 'kind': 'ontology_module', 'enabled': True})
        initial = publish(post, signer, publisher, '1.0.0', BETA)
        changed = publish(post, signer, publisher, '2.0.0', UPDATED)
        def fetch(selection, label=None, expected=None, **options):
            before = len(calls)
            start = monotonic()
            result = sync(cli, state, endpoint, selection, cache, **options)
            observed = calls[before:]
            assert [(route, path, status) for route, path, status, _ in observed] == expected, observed
            if label:
                timings[label] = {'payload_bytes': sum(item[-1] for item in observed),
                                  'wall_ms': round((monotonic() - start) * 1000, 2)}
            return result

        read = [('/read', None, 200)]
        fetch(initial, expected=[('/read', None, 403)], actor=4, error='403 Forbidden')
        fetch(initial, expected=read, registry=ORIGINS[1], error='pinned origin')
        fetch(initial | {'manifest_digest': '0' * 64}, expected=read, error='manifest digest')
        overrides[('/read', None)] = lambda reply: reply | {'envelope': '{}'}
        fetch(initial, expected=read, error='DSSE envelope')
        unrelated = package(signer, ORIGINS[0], public(signer, 4), actor=4)['envelope']
        overrides[('/read', None)] = lambda reply: reply | {'envelope': unrelated}
        fetch(initial, expected=read, error='manifest signature')
        overrides.clear()
        entered, release = Event(), Event()
        overrides[('/payload', 'beta.ttl')] = (entered, release)
        interrupted = monotonic()
        before = len(calls)
        process = subprocess.Popen(invocation(cli, endpoint, initial, cache), cwd=state, env=fixture_env(state),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            assert entered.wait(timeout=15), 'CLI did not reach the second payload'
            assert (cache / ('blob-' + sha256(ALPHA).hexdigest())).read_bytes() == ALPHA
            assert not (cache / ('manifest-' + initial['manifest_digest'] + '.dsse.json')).exists()
            process.kill()
            process.communicate(timeout=5)
            assert process.returncode < 0
        finally:
            release.set()
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=5)
        interrupted_calls = calls[before:]
        assert [(route, path, status) for route, path, status, _ in interrupted_calls] == (
            read + [('/payload', 'alpha.ttl', 200), ('/payload', 'beta.ttl', 0)]
        )
        timings['interrupted'] = {'payload_bytes': sum(item[-1] for item in interrupted_calls),
                                  'wall_ms': round((monotonic() - interrupted) * 1000, 2)}

        restart()
        overrides.clear()
        resumed = fetch(initial, 'resumed', read + [('/payload', 'beta.ttl', 200)])
        assert resumed == {'manifest_digest': initial['manifest_digest'], 'files': 2, 'fetched': 1, 'payload_bytes': 4096}
        unchanged = fetch(initial, 'unchanged', read)
        assert unchanged == resumed | {'fetched': 0, 'payload_bytes': 0}
        alpha_path = cache / ('blob-' + sha256(ALPHA).hexdigest())
        alpha_path.write_bytes(bytes(len(ALPHA)))
        fetch(initial, expected=read + [('/payload', 'alpha.ttl', 200)])
        assert alpha_path.read_bytes() == ALPHA
        overrides[('/payload', 'beta.ttl')] = lambda reply: reply | {'content': b64encode(BETA).decode()}
        fetch(changed, expected=read + [('/payload', 'beta.ttl', 200)], error='payload differs')
        overrides.clear()
        fetch(changed, 'changed', read + [('/payload', 'beta.ttl', 200)])
        post('/registry/revoke', changed)
        fetch(changed, expected=[('/read', None, 410)], error='410 Gone')
    assert [timings[label]['payload_bytes'] for label in ('interrupted', 'resumed', 'unchanged', 'changed')] == [
        4096, 4096, 0, 4096,
    ]
    print(json.dumps(timings, sort_keys=True), flush=True)
    graph(cli, host, state, [cache / ('blob-' + sha256(module).hexdigest()) for module in (ALPHA, BETA)])


def graph(cli, host, state, modules):
    files = [path.read_text().splitlines() for path in modules]
    graph_results = []
    expected = [[TERM], [TERM, 'urn:fixture:a', 'urn:fixture:b'],
                [TERM, 'urn:fixture:a', 'urn:fixture:b', 'urn:fixture:c']]
    graph_start = monotonic()
    for split in (False, True):
        directory = state / f'graph-{split}'
        args = (TERM, '--predicate', RELATION)
        with host(directory) as origin:
            command, post, publish = commands(cli, origin, state)
            command(1, 'bootstrap')
            reader = command(2, 'pubkey', text=True)
            post(1, '/grants', {'id': 'registry-graph-reader', 'parent_id': 'root-spec',
                                'branch': DESTINATION, 'recipient': reader, 'actions': ['read'],
                                'delegable': False})
            post(1, '/imports', {'destination': '/spec/private-registry/', 'source': 'hidden',
                                'format': 'turtle', 'policy': 'trust_import',
                                'content': f'<{TERM}> <{RELATION}> <urn:fixture:secret> .\n'
                                           '<urn:fixture:secret> <urn:fixture:label> "hidden" .'})
            if split:
                publish('alpha', files[0])
                publish('beta', files[1])
                publish('duplicate', files[0])
            else:
                publish('combined', files[0] + files[1])
                publish('duplicate', files[0])
            admin = command(1, 'neighborhood', *args, '--depth', '2')
            assert 'urn:fixture:secret' in [entity['iri'] for entity in admin['entities']]
            depths = [command(2, 'neighborhood', *args, '--depth', str(depth)) for depth in range(3)]
            assert [[entity['iri'] for entity in result['entities']] for result in depths] == expected
            assert all(result['sha256'] and result['cursor'] is None for result in depths)
            page = (*args, '--depth', '2', '--page-size', '2')
            first = command(2, 'neighborhood', *page)
            assert first['entities'] == depths[2]['entities'][:2] and first['sha256'] is None
            resume = (*page, '--cursor', first['cursor'])
            command(1, 'neighborhood', *resume, error='snapshot unavailable')
        with host(directory) as origin:
            command, post, publish = commands(cli, origin, state)
            last = command(2, 'neighborhood', *resume)
            assert last['entities'] == depths[2]['entities'][2:] and last['sha256'] == depths[2]['sha256']
            # This source replacement changes the bound revision without changing the logical result.
            publish('duplicate', ['<urn:unrelated> <urn:fixture:label> "replacement" .'])
            assert command(2, 'neighborhood', *args, '--depth', '2') == depths[2]
            command(2, 'neighborhood', *resume, error='snapshot unavailable')
            fresh = command(2, 'neighborhood', *page)['cursor']
            post(1, '/grants/registry-graph-reader/revoke', {})
            command(2, 'neighborhood', *page, '--cursor', fresh, error='snapshot unavailable')
        graph_results.append(depths)
    assert graph_results[0] == graph_results[1]
    print(json.dumps({'graph_entities_by_depth': list(map(len, expected)),
                      'graph_sha256_by_depth': [row['sha256'] for row in graph_results[0]],
                      'graph_wall_ms': round((monotonic() - graph_start) * 1000, 2)}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('host', choices=('native', 'workerd'))
    parser.add_argument('--native', type=Path)
    parser.add_argument('--worker-config', type=Path)
    parser.add_argument('--signer', type=Path)
    parser.add_argument('--cli', type=Path)
    args = parser.parse_args()
    cli_manifest = ROOT / 'crates/cli/Cargo.toml'
    if args.cli is None:
        subprocess.run(['cargo', 'build', '--locked', '--manifest-path', cli_manifest,
                        '--bin', 'tixology'], check=True)
    cli = args.cli.resolve() if args.cli else cargo_target(cli_manifest) / 'debug/tixology'
    with TemporaryDirectory(prefix='tix-registry-sync-') as temporary:
        state = Path(temporary)
        for name in list(os.environ):
            if name.startswith('TIXOLOGY_'):
                del os.environ[name]
        os.environ.update(CLOUDFLARE_CF_FETCH_ENABLED='false',
                          CLOUDFLARE_DEV_REGISTRY_PATH=str(state / 'wrangler'))
        host = partial(native, executable=args.native.resolve() if args.native else None) if args.host == 'native' else (
            partial(worker, config=args.worker_config.resolve()) if args.worker_config else suite_worker())
        exercise(cli, host, state, args.signer.resolve() if args.signer else build_signer())


if __name__ == '__main__':
    main()
