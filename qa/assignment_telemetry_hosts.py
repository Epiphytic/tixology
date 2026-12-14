"""Qualify H1 against signed local server receipts and the actual E2 and CLI readers."""
import argparse
from functools import partial
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory
from time import monotonic
from unittest.mock import patch

from run import ROOT, native, worker
from slot2_exact_claim import BUILDER, OPERATOR, PROJECT, TARGET, signed

sys.path.insert(0, str(ROOT / 'integrations/agent-turn/scripts'))
sys.path.insert(0, str(ROOT / 'crates/identity/tools'))
from attempt_telemetry import correlate, observe
from test_consume_providers import NOW, Transport, providers, request


def exercise(origin, signer, cli, root):
    def message(method, path, body=None, *, actor=1, status=200):
        return signed(origin, signer, method, PROJECT + path, body, actor=actor, expect=status)

    message('POST', '/bootstrap', {'recipient': OPERATOR}, status=201)
    message('POST', '/grants', {'id': 'slot2', 'parent_id': 'root-task', 'recipient': BUILDER,
                                'branch': TARGET, 'actions': ['read', 'claim'], 'delegable': False}, status=201)
    message('POST', '/nodes', {'id': 'target', 'path': TARGET, 'title': 'fixture build'}, status=201)
    operation, provider_operation = '1' * 64, 'pr-369-smoke'
    body = {'lease_seconds': 200, 'exact': {'operation_id': operation, 'path': TARGET,
            'signer': BUILDER, 'grant': 'slot2', 'version': 1, 'previous_generation': None}}
    receipts = [message('POST', '/tasks/target/claim', body, actor=2) for _ in range(2)]
    assert receipts[0] == receipts[1]
    for receipt in receipts:
        del receipt['token']
    first = receipts[0]
    project = PROJECT.rsplit('/', 1)[1]
    env = {**os.environ, 'XDG_STATE_HOME': str(root / 'state'), 'XDG_CONFIG_HOME': str(root / 'config')}
    repo = root / 'repo'
    repo.mkdir()

    def local(*args):
        command = [cli, '--origin', origin, '--project', project, *args]
        result = subprocess.run(command, cwd=repo, env=env, check=False, capture_output=True, timeout=12)
        assert result.returncode == 0, result.stderr.decode()
        return result.stdout

    subprocess.run(['git', 'init', '-q', str(repo)], env=env, check=True)
    composition, lock = root / 'composition.json', root / 'workflow.lock.json'
    composition.write_bytes(local('workflow', 'catalog', 'resolve', '--template'))
    lock.write_bytes(local('workflow', 'catalog', 'resolve', str(composition)))
    verified = json.loads(local('workflow', 'catalog', 'verify', str(composition), str(lock)))
    attempt = '2' * 32
    provider_input = request('advisory')
    workflow = provider_input['context']['workflow_digest']
    scope = {'project': project, 'ticket': 'target', 'root_task': 'target', 'phase': 'trial', 'role': 'builder',
             'revision': first['revision'], 'generation': first['generation'], 'claim_id': first['claim_id'],
             'lock_digest': verified['lock_digest'], 'workflow_digest': workflow,
             'operation_ids': [operation, provider_operation]}
    provider_input.update(operation_id=provider_operation, assignment={'generation': scope['generation'],
                                                                          'lock_digest': scope['lock_digest']})
    provider_input['context'].update(project=project, ticket='target', revision=scope['revision'])
    transport = Transport()
    provider_reports = [providers.consume(provider_input, root / 'providers.sqlite', NOW, transport=transport)
                        for _ in range(2)]
    assert provider_reports[0]['providers'][0]['outcome'] == 'positive'
    assert provider_reports[1]['providers'][0]['cache_hit'] and len(transport.calls) == 2
    env.update(TIXOLOGY_TRACE_RUN_ID=attempt, TIXOLOGY_TRACE_TICKET_ID='target',
               TIXOLOGY_TRACE_CLAIM_ID=first['claim_id'])
    local('trace', 'enable')
    local('trace', 'record', 'launch', '--host', 'codex', '--coverage', 'partial')
    trace = json.loads(local('trace', 'export', '--include-private'))
    journal = root / 'journal'
    journal.mkdir(mode=0o700)
    activation = {'attempt': attempt, 'revision': scope['revision'], 'host': 'codex',
                  'binding': dict(project=project, ticket='target', claim=scope['claim_id'], generation=scope['generation']),
                  'workflow': {'workflow_digest': workflow}}
    observe(journal, activation, 'prepared', lock_digest=scope['lock_digest'])
    observe(journal, activation, 'finished', lock_digest=scope['lock_digest'], outcome='cancelled', cleanup='failed')
    rows = [json.loads(line) for line in (journal / (attempt + '.jsonl')).read_text().splitlines()]
    report = correlate(scope, verified, rows, trace, receipts, provider_reports, {})
    assert report['accepted_operations'] == 1 and report['replayed_receipts'] == 1, report
    assert report['provider_operations'] == 1 and report['gaps']['unknown_usage'] == 1, report
    [joined] = report['attempts']
    assert joined['host_observed'] and joined['outcome'] == 'cancelled' and joined['cleanup'] == 'failed', report
    assert provider_operation not in json.dumps(report) and 'example/project' not in json.dumps(report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cli', type=Path, required=True)
    parser.add_argument('--native', type=Path, required=True)
    parser.add_argument('--signer', type=Path, required=True)
    args = parser.parse_args()
    cli, signer, executable = [path.resolve(strict=True) for path in (args.cli, args.signer, args.native)]
    worker_root = ROOT / 'crates/worker'
    config = (worker_root / 'wrangler.toml').read_text().replace(
        '[build]\ncommand = "worker-build --release --locked"\n', '')
    with NamedTemporaryFile(mode='w', suffix='.toml', dir=worker_root) as prepared:
        prepared.write(config)
        prepared.flush()
        for label, launch in (('sqlite', partial(native, executable=executable)),
                              ('workerd', partial(worker, config=Path(prepared.name)))):
            started = monotonic()
            with TemporaryDirectory(prefix=f'h1-{label}-') as disposable:
                root = Path(disposable).resolve()
                with patch.dict(os.environ, {
                    'PATH': os.environ['PATH'], 'CLOUDFLARE_CF_FETCH_ENABLED': 'false',
                    'CLOUDFLARE_DEV_REGISTRY_PATH': str(root / 'registry'), 'npm_config_offline': 'true',
                    'npm_config_cache': os.environ.get('npm_config_cache', str(Path.home() / '.npm')),
                }, clear=True), launch(root / 'server') as origin:
                    exercise(origin, signer, cli, root)
            print(f'{label}: signed receipt replay, verified lock, CLI host trace and E2 advisory cache joined in '
                  f'{monotonic() - started:.2f}s', flush=True)


if __name__ == '__main__':
    main()
