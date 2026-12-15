"""Local synthetic CLI for the agent CLI baseline."""

import json
from pathlib import Path
import sys


FLAG_VALUES = {'--ticket', '--body-file', '--confidence', '--evidence', '--run-id'}


def normalized(words):
    """Allow options to precede or follow positionals in these narrow fixtures."""
    aliases = {('help',): ['--help'], ('help', 'learn'): ['learn', '--help']}
    words = aliases.get(tuple(words), words)
    positionals = []
    options = {}
    args = iter(words)
    for word in args:
        if word == '-h':
            word = '--help'
        if not word.startswith('--'):
            positionals.append(word)
            continue
        name, equals, value = word.partition('=')
        if name in options:
            return None
        if name in FLAG_VALUES:
            value = value if equals else next(args, '')
            if not value or value.startswith('--'):
                return None
        elif equals:
            return None
        options[name] = value
    return positionals, options


def same_command(actual, expected):
    return normalized(actual) == normalized(expected)


def main():
    root = Path(__file__).resolve().parent
    case = json.loads((root / 'case.json').read_text())
    for help_entry in case.get('help', []):
        if same_command(sys.argv[1:], help_entry['args']):
            print(help_entry['text'])
            return 0
    try:
        index = next(i for i, step in enumerate(case['steps']) if same_command(sys.argv[1:], step))
    except StopIteration:
        print('{"code":"unsupported_fixture_command"}', file=sys.stderr)
        return 2
    if case.get('write') == index:
        if (root / 'observation.txt').read_text() != 'The replay produced one receipt.\n':
            print('{"code":"changed_observation"}', file=sys.stderr)
            return 2
        state_path = root / 'state.json'
        if state_path.exists():
            state = json.loads(state_path.read_text())
            state['writes'] += 1
            state['receipts'] = 1
            state_path.write_text(json.dumps(state))
    print(json.dumps(case['responses'][index], sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
