"""Profile independent review leases on disposable local SQLite hosts."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import http.client
import json
import math
import sqlite3
from pathlib import Path
import tempfile
import threading
import time
from urllib.parse import urlsplit

from run import ROOT, native, worker
from signing import OPERATOR, authorize

parser = argparse.ArgumentParser()
parser.add_argument('host', choices=('native', 'worker'))
parser.add_argument('signer', type=Path)
parser.add_argument('--native-binary', type=Path)
parser.add_argument('--worker-config', type=Path)
args = parser.parse_args()
if args.host == 'native' and not args.native_binary:
    parser.error('--native-binary required on native')
if args.host == 'worker' and not args.worker_config:
    parser.error('--worker-config required on worker')
project = '/projects/review-role-lease-profile'
build = 'https://tixology.dev/workflows/reviewed-build#'
iri = 'https://tixology.dev/workflows/predetermined-tree'
preview = '3b587b831a90a6dc37fb26c514d0b796033556ae62d113108e992f961ddb5c79'
reviewer = 'c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5'
builder = 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9'
issuer = 'fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556'
patch = (ROOT / 'qa/fixtures/workflow-builder.patch').read_text()
artifact = {'base': 'b' * 40, 'head': 'a' * 40, 'patch': patch,
            'sha256': hashlib.sha256(patch.encode()).hexdigest()}

def request(origin, method, path, value=None, key=1):
    body = json.dumps(value, separators=(',', ':')).encode() if value is not None else None
    headers = {'Authorization': authorize(args.signer, origin, method, path, body, f'{key:064x}')}
    if body is not None:
        headers['Content-Type'] = 'application/json'
    destination = urlsplit(origin)
    with closing(http.client.HTTPConnection(destination.hostname, destination.port, timeout=5)) as conn:
        conn.request(method, path, body, headers)
        response = conn.getresponse()
        return response.status, json.loads(response.read())

def expect(origin, method, path, status, value=None, key=1):
    actual, body = request(origin, method, path, value, key)
    assert status == actual, (method, path, actual, body)
    return body

def create_attempt(origin, number):
    name = f'task-{number}'
    task = f'{project}/tasks/{name}'
    path = f'/task/phase/{name}/'
    expect(origin, 'POST', project + '/nodes', 201, {'id': name, 'path': path, 'title': name})
    expect(origin, 'POST', task + '/accept', 200,
           {'workflow_digest': preview, 'enrollment_issuer': issuer})
    current = expect(origin, 'GET', task + '/workflow', 200)
    revision = current['work_revision']
    state = current['workflow']['state']
    expect(origin, 'POST', task + '/workflow/events', 200,
           {'workflow_digest': preview, 'expected_revision': revision, 'expected_state': state,
            'transition': build + 'accept-phase-transition', 'idempotency_key': 'phase-review'}, key=2)
    provision = expect(origin, 'POST', project + '/tasks/provision', 201,
                       {'idempotency_key': f'provision-{number}', 'assignee': builder, 'nogrants': True,
                        'grants': [{'action': action, 'branch': path} for action in ['claim', 'read']],
                        'workflow_enrollment': {'task': name, 'digest': preview, 'revision': revision}}, key=6)
    grant = provision['grants'][0]['id']
    enrolled = expect(origin, 'POST', task + '/workflow/events', 200,
           {'workflow_digest': preview, 'expected_revision': revision, 'expected_state': build + 'enrollment',
            'transition': build + 'enroll-transition', 'enrollment_grant_id': grant,
            'idempotency_key': 'enroll'}, key=3)
    return task + '/workflow', revision, grant, enrolled['event_id']

def claim(revision, grant, key='claim', duration=30):
    return {'workflow_digest': preview, 'expected_revision': revision,
            'expected_state': build + 'artifact-ready', 'attempt': 1, 'role': build + 'builder',
            'enrollment_grant_id': grant, 'expected_generation': 0, 'lease_seconds': duration,
            'idempotency_key': key}

def submit(revision, grant, generation):
    return {'workflow_digest': preview, 'expected_revision': revision,
            'expected_state': build + 'artifact-ready', 'transition': build + 'submit-transition',
            'role': build + 'builder', 'lease_generation': generation, 'enrollment_grant_id': grant,
            'artifact': artifact, 'idempotency_key': 'submit'}

ONTOLOGY = ("ontology", 4, "ontology-ready", "ontology-reviewer")
TECHNICAL = ("technical", 5, "technical-review-ready", "technical-reviewer")


def review_claim(stage, revision, enrolled, built, key='claim-role', ontology=None):
    label, _, state, role = stage
    body = {'workflow_digest': preview, 'expected_revision': revision,
            'expected_state': build + state, 'attempt': 1, 'role': build + role,
            'review_grant_id': f'{label}-review', 'enrollment_event_id': enrolled,
            'artifact_event_id': built, 'expected_generation': 0,
            'lease_seconds': 300, 'idempotency_key': key}
    if ontology is not None:
        body['ontology_event_id'] = ontology
    return body


def review_approval(stage, lease):
    label, _, state, role = stage
    review = {'artifact_event_id': lease['artifact_event'], 'base': artifact['base'],
              'head': artifact['head'], 'sha256': artifact['sha256'],
              'verification': 'localGitDiff', 'findings': 'Profile signed review fixture'}
    if lease.get('ontology_event') is not None:
        review['ontology_event_id'] = lease['ontology_event']
    return {'workflow_digest': preview, 'expected_revision': lease['work_revision'],
            'expected_state': build + state, 'role': build + role,
            'transition': build + f'approve-{label}-transition',
            'review_grant_id': lease['grant_id'], 'lease_generation': lease['generation'],
            'enrollment_event_id': lease['enrollment_event'],
            'review': review, 'idempotency_key': 'approve-role'}


def direct_update_blocked(state, task, final_state):
    root = Path(state)
    for path in sorted(set(root.rglob('*.sqlite')) | set(root.rglob('*.sqlite3'))):
        with closing(sqlite3.connect(f'{path.as_uri()}?mode=rw', uri=True)) as db:
            db.execute('PRAGMA query_only=ON')
            if not db.execute("SELECT 1 FROM sqlite_schema WHERE name='workflow_attempt_review_receipts'").fetchone():
                continue
            with closing(sqlite3.connect(':memory:')) as copy:
                db.backup(copy)
                try:
                    copy.execute('UPDATE task_workflow_pins SET state=? WHERE task_id=?',
                                 (build + final_state, task))
                except sqlite3.IntegrityError as error:
                    assert 'exact transition receipt' in str(error), str(error)
                else:
                    raise AssertionError('Pin advanced without approval receipt')
            return
    raise AssertionError('Project SQLite not found')


def p95(samples):
    return sorted(samples)[math.ceil(.95 * len(samples)) - 1]


host = native if args.host == 'native' else worker
options = {'executable': args.native_binary} if args.host == 'native' else {'config': args.worker_config}
with tempfile.TemporaryDirectory(prefix='review-role-profile-') as state:
    records = []
    pre_approval = None
    with host(state, crash_on_exit=True, **options) as origin:
        expect(origin, 'POST', project + '/bootstrap', 201, {'recipient': OPERATOR})
        expect(origin, 'POST', project + '/phases', 201, {'id': 'phase', 'path': '/task/phase/'})
        for name, actor, actions, delegable in [
            ('reviewer', reviewer, ['read', 'approve'], False),
            ('issuer', issuer, ['read', 'write', 'claim'], True),
            ('ontology-review', 'e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13',
             ['read', 'approve'], False),
            ('technical-review', '2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4',
             ['read', 'approve'], False),
        ]:
            expect(origin, 'POST', project + '/grants', 201,
                   {'id': name, 'parent_id': 'root-task', 'recipient': actor,
                    'branch': '/task/phase/', 'actions': actions, 'delegable': delegable})
        expect(origin, 'POST', project + '/phases/authority', 201, {'grant': 'reviewer'})
        for label in ['ontology', 'technical']:
            expect(origin, 'POST', project + '/workflow/review-authority',
                   201, {'grant': f'{label}-review', 'stage': label})
        expect(origin, 'POST', project + '/workflow/activations', 200,
               {'workflow': iri, 'digest': preview, 'expected_generation': 0, 'idempotency_key': 'preview'})
        metrics = {name: [] for name in ['ontology_claim', 'ontology_approval', 'technical_claim', 'technical_approval']}
        for number in range(31):
            path, revision, grant, enrollment = create_attempt(origin, number)
            lease = expect(origin, 'POST', path + '/leases', 200, claim(revision, grant), key=3)
            built = expect(origin, 'POST', path + '/attempts/1/events', 200, submit(revision, grant, lease['generation']), key=3)
            ontology = None
            receipts = []
            for stage in [ONTOLOGY, TECHNICAL]:
                label, actor, _, _ = stage
                body = review_claim(stage, revision, enrollment, built['event_id'], ontology=ontology)
                if number == 0 and stage == ONTOLOGY:
                    gate = threading.Barrier(2)
                    def race(operation):
                        attempt = {**body, 'idempotency_key': operation}
                        gate.wait(timeout=5)
                        status, answer = request(origin, 'POST', path + '/review-leases', attempt, key=actor)
                        return status, answer, attempt
                    with ThreadPoolExecutor(max_workers=2) as pool:
                        outcomes = list(pool.map(race, ['claim-a', 'claim-b']))
                    assert sorted(row[0] for row in outcomes) == [200, 409], outcomes
                    (_, role_lease, body), = [row for row in outcomes if row[0] == 200]
                else:
                    started = time.perf_counter_ns()
                    role_lease = expect(origin, 'POST', path + '/review-leases', 200, body, key=actor)
                    if number not in (0, 30):
                        metrics[label + '_claim'].append((time.perf_counter_ns() - started) / 1_000_000)
                assert role_lease['expires_at'] - role_lease['recorded_at'] == 300_000_000
                approval = review_approval(stage, role_lease)
                if number == 30 and stage == TECHNICAL:
                    pre_approval = (path, actor, body, role_lease, approval)
                    break
                started = time.perf_counter_ns()
                receipt = expect(origin, 'POST', path + '/attempts/1/reviews', 200, approval, key=actor)
                if number not in (0, 30):
                    metrics[label + '_approval'].append((time.perf_counter_ns() - started) / 1_000_000)
                assert receipt['artifact_event'] == built['event_id']
                assert receipt.get('ontology_event') == ontology
                ontology = receipt['event_id']
                receipts.append((actor, body, role_lease, approval, receipt))
            if number != 30:
                records.append((path, receipts))
        assert expect(origin, 'GET', project + '/tasks/ready', 200) == []
    direct_update_blocked(state, 'task-30', 'integration-ready')
    with host(state, crash_on_exit=True, **options) as origin:
        path, actor, body, lease, approval = pre_approval
        assert expect(origin, 'POST', path + '/review-leases', 200, body, key=actor) == lease
        final = expect(origin, 'POST', path + '/attempts/1/reviews', 200, approval, key=actor)
        assert final['to_state'] == build + 'integration-ready', final
    with host(state, **options) as origin:
        assert expect(origin, 'POST', path + '/attempts/1/reviews', 200, approval, key=actor) == final
        assert expect(origin, 'GET', path, 200, key=actor)['workflow']['state'] == build + 'integration-ready'
        for work, receipts in [records[0], records[-1]]:
            for reviewer_actor, input_claim, role_lease, input_approval, result in receipts:
                assert expect(origin, 'POST', work + '/review-leases', 200, input_claim, key=reviewer_actor) == role_lease
                assert expect(origin, 'POST', work + '/attempts/1/reviews', 200, input_approval, key=reviewer_actor) == result
    print(json.dumps({'host': args.host, 'tasks': 31, 'committed_approvals': 62,
                      'timed_samples_each': 29, 'one_race_winner': True,
                      'schema_pin_guard': True, 'sigkill_pre_and_post_approval': True,
                      'p95_ms': {name: p95(samples) for name, samples in metrics.items()}},
                     sort_keys=True))
