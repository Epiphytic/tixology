"""Measure signed policy reads and check a schema 107 upgrade on a disposable host."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
import json

from run import ROOT, native, suite_worker
import sys
sys.path.insert(0, str(ROOT / 'crates/native/scripts'))
from signing import OPERATOR, build_signer
from workflow_rework_profile import signed


def check(previous, current, state, signer):
    def send(method, path, body=None, expected=200):
        return signed(origin, signer, method, '/projects/policy-upgrade' + path, body, expect=expected)

    route = '/tasks/sample/policy'
    with previous(state) as origin:
        send('POST', '/bootstrap', {'recipient': OPERATOR}, 201)
        send('POST', '/nodes', {'id': 'sample', 'title': 'Check src/out.rs',
                                'path': '/task/sample/'}, 201)
        send('GET', route, expected=404)

    with current(state) as origin:
        assert send('GET', route)['rules'] == []
        for i in range(257):
            if i in (1, 32, 256):
                start = perf_counter()
                result = send('GET', route)
                elapsed = perf_counter() - start
                assert len(result['rules']) == i and len(result['requirements']) == 1
                assert len(result['requirements'][0]['sources']) == i
                print(json.dumps(dict(matches=i, signed_ms=round(elapsed * 1000, 2))))
            send('POST', f'/rules/check-{i}/promote', {
                'expected_revision': 0, 'selector': {'file': 'src/out.rs'},
                'requirements': [{'kind': 'test', 'test': 'check output'}]}, 201)
        send('GET', route, expected=409)
    with current(state) as origin:
        send('POST', '/rules/check-256/revoke', {'expected_revision': 1}, 201)
        assert len(send('GET', route)['rules']) == 256


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('host', choices=['native', 'workerd'])
    parser.add_argument('previous', type=Path, help='Schema 107 binary or local Worker configuration')
    args = parser.parse_args()
    worker = suite_worker()
    if args.host == 'native':
        previous = lambda state: native(state, executable=args.previous.resolve())
        current = native
    else:
        previous = lambda state: worker(state, config=args.previous.resolve())
        current = worker
    with TemporaryDirectory(dir=ROOT) as folder:
        check(previous, current, Path(folder), build_signer())
