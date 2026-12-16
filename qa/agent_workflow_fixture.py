"""Extend the historical shim only for the newer benchmark's value flags."""

import sys

# Keep the historical fixture, its matcher and its reader unchanged.
import agent_cli_fixture
from agent_cli_fixture import same_command as baseline_command

EXTENDED = {"--fields", "--operation-key"}


def split_options(words):
    rest = []
    values = {}
    argv = iter(words)
    for token in argv:
        flag, equals, value = token.partition("=")
        if flag not in EXTENDED:
            rest.append(token)
            continue
        value = value if equals else next(argv, "")
        if not value or value.startswith("--") or flag in values:
            return None
        values[flag] = value
    return rest, values


def matched_command(actual, expected):
    got, want = split_options(actual), split_options(expected)
    return got is not None and want is not None and got[1] == want[1] and baseline_command(got[0], want[0])


if __name__ == "__main__":
    agent_cli_fixture.same_command = matched_command
    raise SystemExit(agent_cli_fixture.main())
