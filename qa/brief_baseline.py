"""Measure visible fixture input. Do not read live claims or private bindings."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

QA = Path(__file__).resolve().parent
sys.path.insert(0, str(QA.parent / 'integrations/agent-turn/scripts'))
import intake


def wire(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def measure(vector, encode=None):
    payload = vector['payload']
    if hashlib.sha256(wire(payload).encode()).hexdigest() != vector['sha256']:
        raise ValueError('changed payload')
    if not {'revision', 'project', 'rules', 'task', 'progress', 'workflow', 'references'} <= payload.keys():
        raise ValueError('missing execution inputs')
    task = payload['task']
    progress = payload['progress']
    snapshot = dict(task=task, revision=payload['revision'], context=dict(rules=payload['rules']),
                    intake=dict(project_ontologies=[], decisions=[]))
    selector = '[.task.document, .context.rules'
    if progress['handoff']:
        snapshot['stop_checkpoint'] = progress['handoff']
        selector += ', .stop_checkpoint'
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / 'assignment.json'
        path.write_text(wire(snapshot))
        worker = intake.worker_content(path, dict(ticket=task['id'], project=payload['project']))
        inline = intake.start_content(path)
        result = subprocess.check_output(['jq', selector + ']', str(path)], text=True)
    brief = wire(vector)
    action = progress['next_action']
    required = [action, task['document']['description'], *(item for rule in payload['rules'] for item in rule['requirements'])]

    def missing(prompt):
        return int(any(item not in prompt for item in required))

    if missing(worker + result):
        raise ValueError('combined read cannot resolve the assignment')
    report = dict(first_action=action, worker_reads=missing(worker),
                  inline_reads=missing(inline), brief_reads=missing(brief))
    if encode:
        report.update(worker_tokens=len(encode(worker)) + len(encode(result)),
                      inline_tokens=len(encode(inline)), brief_tokens=len(encode(brief)))
        # Frozen at 741f5c77 with o200k_base. Live prompt growth cannot raise the limit.
        baseline = 442 if progress['handoff'] else 214
        if report['brief_tokens'] > baseline + 512:
            raise ValueError('brief cost exceeds the reviewed limit')
    return report


if __name__ == '__main__':
    import tiktoken
    encode = tiktoken.get_encoding('o200k_base').encode_ordinary
    vectors = json.loads((QA / 'fixtures/execution-brief-v1.json').read_text())
    print('AGENTS.md', len(encode((QA.parent / 'AGENTS.md').read_text())))
    for name in ('fresh', 'resume'):
        print(name, measure(vectors[name], encode))
