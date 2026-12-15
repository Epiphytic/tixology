"""Regenerate the Rust conformance test digests from the offline Python oracle."""

import argparse
from hashlib import sha256
from itertools import product
from pathlib import Path

from graph_solvability_oracle import Action, Outcome, classify

OUTCOMES = (Outcome.FEASIBLE, Outcome.CONDITIONAL, Outcome.UNKNOWN, Outcome.INFEASIBLE)


def subset(facts, mask):
    return frozenset(fact for bit, fact in enumerate(facts) if mask & (1 << bit))


def dependency_cases():
    facts = ("a", "b", "c")
    for mask in range(512):
        rules = [Action(fact, subset(facts, mask >> (3 * i))) for i, fact in enumerate(facts)]
        for encoded in range(64):
            classes = tuple((encoded >> (2 * i)) & 3 for i in range(3))
            assumptions = [
                {fact for i, fact in enumerate(facts) if classes[i] == tier}
                for tier in range(3)
            ]
            yield facts, classify(
                facts, rules, initial=assumptions[0], external=assumptions[1],
                unknown=assumptions[2],
            )


def alternative_cases():
    facts = ("a", "b")
    rules = [Action(fact, subset(facts, mask)) for fact in facts for mask in range(4)]
    for mask in range(256):
        selected = [rule for i, rule in enumerate(rules) if mask & (1 << i)]
        for external, unknown in product(range(4), repeat=2):
            yield facts, classify(
                facts, selected, external=subset(facts, external), unknown=subset(facts, unknown),
            )


def random_cases():
    """Use a portable xorshift32 stream shared with the Rust differential test."""
    state = 0x6D2B79F5

    def draw(bound):
        nonlocal state
        state ^= (state << 13) & 0xffffffff
        state ^= state >> 17
        state ^= (state << 5) & 0xffffffff
        return state % bound

    facts = ("a", "b", "c", "d", "e", "f")
    for _ in range(512):
        assumptions = [subset(facts, draw(1 << len(facts))) for _ in range(3)]
        rules = []
        for _ in range(draw(19)):
            fact = facts[draw(len(facts))]
            opaque = draw(4) == 0
            requires = frozenset(facts[draw(len(facts))] for _ in range(draw(6)))
            rules.append(Action(fact, requires, opaque))
        yield facts, classify(
            facts, rules, initial=assumptions[0], external=assumptions[1],
            unknown=assumptions[2],
        )


def digest(cases):
    result = sha256()
    for facts, outcomes in cases:
        result.update(bytes(OUTCOMES.index(outcomes[fact]) for fact in facts))
    return result.hexdigest()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare with the checked-in digests")
    arguments = parser.parse_args()
    observed = {
        "dependencies": digest(dependency_cases()),
        "alternatives": digest(alternative_cases()),
        "randomized": digest(random_cases()),
    }
    if arguments.check:
        fixture = Path(__file__).parent / "fixtures/graph-oracle-digests.tsv"
        expected = dict(row.split("\t") for row in fixture.read_text().splitlines())
        if expected != observed:
            raise SystemExit(f"Graph oracle digest mismatch: {observed}")
    for name, value in observed.items():
        print(f"{name}\t{value}")
